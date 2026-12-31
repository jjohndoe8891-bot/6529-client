//! Live sync: applies pushed events from any [`crate::transport::Transport`]
//! to the store, and falls back to the REST sync engine whenever the push
//! path may have missed something.
//!
//! - A drop that says which serial preceded it (`prev_serial_no`) extends a
//!   known range or reveals a gap, which is repaired at once.
//! - A drop without that field (today's servers) is taken as contiguous
//!   while the socket has stayed up since the last catch-up: the transport
//!   reports every loss as [`Inbound::Reconnected`], and the server reports
//!   dropped frames as [`Inbound::ResyncRequired`]; both trigger a catch-up
//!   and gap repair.
//! - A `DROP_UPDATE_REF` is resolved by fetching the drop.
//! - Before the first catch-up, and after a failed catch-up, a referenced
//!   drop that could not be fetched or a frame that cannot be read, the next
//!   drop without that field runs a catch-up. A drop with that field does so
//!   too, but waits up to 30 seconds after a failed catch-up.
//! - A page of older drops that could not be read again for edits is tried
//!   later, also after a restart. New drops do not wait for it, and reading
//!   them does not shorten its own wait of up to 30 seconds.

use crate::api::{Api, ApiError, DropRecord};
use crate::outbox;
use crate::store::Store;
use crate::sync::{Live, SyncError, Syncer};
use crate::transport::Inbound;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Pages to read again per wave. Beyond that, the page with the fewest drops
/// between its end and the next one's is given up: the next one covers most
/// of it.
const MAX_REFRESH_POINTS: usize = 8;
/// After this many answers that another try is not expected to change, a page
/// is given up. The newest page takes its place, unless it is that one.
const MAX_REFUSALS: u32 = 8;

/// Failed reads of one page.
#[derive(Clone, Copy, Default)]
struct Tries {
    /// The number of the last one, counted over all pages.
    last: u64,
    /// Those that count towards [`MAX_REFUSALS`].
    refused: u32,
}

/// How long to wait when this many tries in a row had failed before.
fn delay(failures: u32) -> Duration {
    Duration::from_secs((1 << failures.min(5)).min(30))
}

/// The wait before something that failed is tried again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Wait {
    failures: u32,
    until: Option<Instant>,
}

impl Wait {
    fn failed(&mut self) {
        self.until = Some(Instant::now() + delay(self.failures));
        self.failures += 1;
    }

    fn is_over(&self) -> bool {
        self.until.is_none_or(|t| t <= Instant::now())
    }
}

/// Whether the page may be readable later: the server is unreachable, busy
/// or failing, or it wants a renewed sign-in.
fn passing(e: &ApiError) -> bool {
    e.retryable()
        || matches!(
            e,
            ApiError::Http {
                status: 401 | 403 | 408,
                ..
            }
        )
}

/// What one event did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// A drop of the open wave was stored (`new`: first time seen).
    Stored {
        drop_id: String,
        serial_no: i64,
        new: bool,
    },
    /// A catch-up and gap repair ran; this many drops were new.
    Resynced {
        inserted: usize,
    },
    Removed {
        drop_id: String,
    },
    /// Read state, typing, activity elsewhere, or anything else.
    Other,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiveStats {
    pub drops: u64,
    pub new_drops: u64,
    pub gaps_repaired: u64,
    pub resyncs: u64,
    pub refs_fetched: u64,
}

/// Live sync for one open wave.
pub struct LiveSync<'a> {
    api: &'a dyn Api,
    syncer: Syncer<'a>,
    pub wave: String,
    pub stats: LiveStats,
    /// A drop may have been missed: no catch-up has completed yet, or
    /// something failed since the last one.
    behind: bool,
    /// Whether this run has kept a refresh point yet.
    marked: bool,
    /// Pages may still have to be read again for edits.
    stale: bool,
    /// Pages that failed since they were kept.
    tries: BTreeMap<i64, Tries>,
    tried: u64,
    /// Set by a failed catch-up, cleared by one that completes.
    catch_up_wait: Wait,
    /// The same for pages to read again. A catch-up that completes says
    /// nothing about them, so it leaves this alone.
    page_wait: Wait,
}

impl std::fmt::Debug for LiveSync<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveSync")
            .field("wave", &self.wave)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<'a> LiveSync<'a> {
    pub fn new(api: &'a dyn Api, wave: &str) -> LiveSync<'a> {
        LiveSync {
            api,
            syncer: Syncer::new(api),
            wave: wave.into(),
            stats: LiveStats::default(),
            behind: true,
            marked: false,
            stale: false,
            tries: BTreeMap::new(),
            tried: 0,
            catch_up_wait: Wait::default(),
            page_wait: Wait::default(),
        }
    }

    /// Catches up, repairs every gap and reads again what may be edited.
    pub fn resync(&mut self, store: &mut Store) -> Result<Effect, SyncError> {
        self.missed_edits(store)?;
        let inserted = self.catch_up(store)? + self.refresh(store)?;
        Ok(Effect::Resynced { inserted })
    }

    /// Edits do not advance the serial, so a catch-up cannot find them.
    /// Keeps where the known range ends now, before anything moves it.
    fn missed_edits(&mut self, store: &mut Store) -> Result<(), SyncError> {
        self.behind = true;
        self.stale = true;
        if let Some(top) = store.coverage(&self.wave)?.last().map(|r| r.1) {
            store.add_refresh_point(&self.wave, top)?;
            let points = store.refresh_points(&self.wave)?;
            if points.len() > MAX_REFRESH_POINTS {
                let mut covered = (i64::MAX, points[0]);
                for w in points.windows(2) {
                    let between = store.count_between(&self.wave, w[0], w[1])?;
                    covered = covered.min((between, w[0]));
                }
                self.settle(store, covered.1)?;
            }
        }
        self.marked = true;
        Ok(())
    }

    /// New drops and gaps. They never wait for a page read again.
    fn catch_up(&mut self, store: &mut Store) -> Result<usize, SyncError> {
        let done = self.syncer.catch_up(store, &self.wave).and_then(|r| {
            let gaps = self.syncer.repair_gaps(store, &self.wave)?;
            Ok(r.inserted + gaps.inserted)
        });
        if done.is_ok() {
            self.behind = false;
            self.catch_up_wait = Wait::default();
            self.stats.resyncs += 1;
        } else {
            self.catch_up_wait.failed();
        }
        done
    }

    /// Forgets a kept point: its page was read or is given up.
    fn settle(&mut self, store: &mut Store, top: i64) -> Result<(), SyncError> {
        self.tries.remove(&top);
        Ok(store.remove_refresh_point(&self.wave, top)?)
    }

    /// Reads what may be edited again. Anything short of all pages read waits.
    fn refresh(&mut self, store: &mut Store) -> Result<usize, SyncError> {
        let done = self.read_pages(store);
        if matches!(done, Ok((_, true))) {
            self.stale = false;
            self.page_wait = Wait::default();
        } else {
            self.page_wait.failed();
        }
        Ok(done?.0)
    }

    /// Reads the page that ends at each kept point again; false if a drop
    /// missing from one could not be checked. A point is kept until its page
    /// was read or is given up. Pages that have not failed come first, newest
    /// first, then the one that has waited longest since its last try, so a
    /// page that keeps failing cannot hold up the others.
    fn read_pages(&mut self, store: &mut Store) -> Result<(usize, bool), SyncError> {
        let mut inserted = 0;
        let mut failed = None;
        let mut complete = true;
        let mut points = store.refresh_points(&self.wave)?;
        points.sort_by_key(|top| {
            let last = self.tries.get(top).map_or(0, |t| t.last);
            (last, std::cmp::Reverse(*top))
        });
        for top in points {
            match self.syncer.refresh_recent(store, &self.wave, top) {
                Ok((n, true)) => inserted += n,
                Ok((n, false)) => {
                    // Read, but a drop missing from it could not be checked.
                    inserted += n;
                    complete = false;
                    self.tried += 1;
                    self.tries.entry(top).or_default().last = self.tried;
                    continue;
                }
                Err(SyncError::Api(e)) => {
                    let tries = self.tries.entry(top).or_default();
                    self.tried += 1;
                    tries.last = self.tried;
                    if !passing(&e) {
                        tries.refused += 1;
                    }
                    let given_up = tries.refused >= MAX_REFUSALS;
                    // Unreachable or too busy: the others would fail, too.
                    let stop =
                        matches!(e, ApiError::Network(_) | ApiError::Http { status: 429, .. });
                    failed = Some(e);
                    if stop {
                        break;
                    }
                    if !given_up {
                        continue;
                    }
                    let end = store.coverage(&self.wave)?.last().map(|r| r.1);
                    if let Some(newer) = end.filter(|e| *e > top) {
                        store.add_refresh_point(&self.wave, newer)?;
                    }
                }
                Err(e) => return Err(e),
            }
            self.settle(store, top)?;
        }
        match failed {
            Some(e) => Err(e.into()),
            None => Ok((inserted, complete)),
        }
    }

    /// What earlier failures left over. The drop at hand is saved, so a
    /// failed request here is not its error.
    fn left_over(&mut self, store: &mut Store) -> Result<(), SyncError> {
        let mut done = Ok(0);
        if self.behind && self.catch_up_wait.is_over() {
            done = self.catch_up(store);
        }
        // Pages come after a complete catch-up.
        if !self.behind && self.stale && self.page_wait.is_over() {
            done = self.refresh(store);
        }
        match done {
            Err(SyncError::Store(e)) => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn drop(
        &mut self,
        store: &mut Store,
        d: &DropRecord,
        prev: Option<Option<i64>>,
    ) -> Result<Effect, SyncError> {
        let new = store.get(&self.wave, &d.id)?.is_none();
        self.stats.drops += 1;
        if new {
            self.stats.new_drops += 1;
        }
        let stored = Effect::Stored {
            drop_id: d.id.clone(),
            serial_no: d.serial_no,
            new,
        };
        if self.behind && !self.marked {
            self.missed_edits(store)?;
        }
        let ranges = store.coverage(&self.wave)?;
        let Some(&(_, top)) = ranges.last() else {
            // Nothing known yet: take the drop, then catch up around it.
            store.merge(&self.wave, std::slice::from_ref(d))?;
            self.catch_up(store)?;
            self.left_over(store)?;
            return Ok(stored);
        };
        let prev = match prev {
            Some(p) => p,
            None if d.serial_no > top && self.behind => {
                // Something below it may be missing: keep the drop, and let
                // the catch-up extend the known range.
                store.merge(&self.wave, std::slice::from_ref(d))?;
                outbox::reconcile(store, std::slice::from_ref(d))?;
                self.catch_up(store)?;
                self.left_over(store)?;
                return Ok(stored);
            }
            // No prev_serial_no: contiguous while the socket stayed up.
            None if d.serial_no > top => Some(top),
            None => {
                // An update of a drop at or below the top: merge only.
                store.merge(&self.wave, std::slice::from_ref(d))?;
                outbox::reconcile(store, std::slice::from_ref(d))?;
                return Ok(stored);
            }
        };
        if let Live::Gap { .. } = self.syncer.apply_live(store, &self.wave, d, prev)? {
            self.syncer.repair_gaps(store, &self.wave)?;
            self.stats.gaps_repaired += 1;
        }
        self.left_over(store)?;
        Ok(stored)
    }

    /// Applies one pushed event.
    pub fn handle(&mut self, store: &mut Store, ev: &Inbound) -> Result<Effect, SyncError> {
        match ev {
            Inbound::Drop {
                wave_id,
                drop,
                prev_serial,
            } if *wave_id == self.wave => self.drop(store, drop, *prev_serial),
            Inbound::DropRef {
                wave_id, drop_id, ..
            } if *wave_id == self.wave => {
                let d = match self.api.drop_by_id(drop_id) {
                    Ok(d) => d,
                    Err(e) => {
                        self.missed_edits(store)?;
                        return Err(e.into());
                    }
                };
                self.stats.refs_fetched += 1;
                self.drop(store, &d, None)
            }
            Inbound::Deleted { wave_id, drop_id } if *wave_id == self.wave => {
                store.remove(&self.wave, std::slice::from_ref(drop_id))?;
                Ok(Effect::Removed {
                    drop_id: drop_id.clone(),
                })
            }
            Inbound::Reconnected => self.resync(store),
            Inbound::ResyncRequired => {
                self.missed_edits(store)?;
                let mut inserted = self.catch_up(store)?;
                // A busy server may repeat this, so pages keep their wait.
                if self.page_wait.is_over() {
                    inserted += self.refresh(store)?;
                }
                Ok(Effect::Resynced { inserted })
            }
            // A drop frame that could not be decoded; its wave is unknown.
            Inbound::Other(kind)
                if matches!(
                    kind.as_str(),
                    "DROP_UPDATE" | "DROP_UPDATE_REF" | "unparseable"
                ) =>
            {
                self.missed_edits(store)?;
                Ok(Effect::Other)
            }
            _ => Ok(Effect::Other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ApiError;
    use crate::sync::tests::FakeApi;

    fn frame(api: &FakeApi, wave: &str, serial: i64) -> Inbound {
        let d = api
            .drops
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.wave_id == wave && d.serial_no == serial)
            .cloned()
            .unwrap();
        Inbound::Drop {
            wave_id: wave.into(),
            drop: Box::new(d),
            prev_serial: None,
        }
    }

    #[test]
    fn contiguous_pushes_then_a_reconnect_repairs_what_was_missed() {
        let api = FakeApi::default();
        api.add("w", 30);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        // Pushed while connected: no REST call.
        let s = api.add("w", 3);
        let calls = *api.calls.lock().unwrap();
        for serial in &s {
            let e = live.handle(&mut store, &frame(&api, "w", *serial)).unwrap();
            assert!(matches!(e, Effect::Stored { new: true, .. }));
        }
        assert_eq!(
            *api.calls.lock().unwrap(),
            calls,
            "no fetch while contiguous"
        );
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        // The socket drops; 12 drops are posted; it reconnects.
        let missed = api.add("w", 12);
        let Effect::Resynced { inserted } = live.handle(&mut store, &Inbound::Reconnected).unwrap()
        else {
            panic!()
        };
        assert_eq!(inserted, 12);
        assert!(missed.iter().all(|m| store.holds_serial("w", *m).unwrap()));
        assert_eq!(store.count("w").unwrap(), 45);
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        // A late duplicate frame changes nothing.
        let dup = frame(&api, "w", s[0]);
        assert!(matches!(
            live.handle(&mut store, &dup).unwrap(),
            Effect::Stored { new: false, .. }
        ));
        assert_eq!(store.count("w").unwrap(), 45);
    }

    #[test]
    fn reconnect_refreshes_recent_edits_and_checks_missing_drops_by_id() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        {
            let mut drops = api.drops.lock().unwrap();
            drops[0].content = "edited".into();
            drops[0].updated_at = Some(100_000);
            drops.remove(1);
        }
        // New posts must not push the old window out of reach.
        api.add("w", 205);
        *api.fail_next_lookup.lock().unwrap() = Some(ApiError::Network("offline".into()));
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert_eq!(store.get("w", "w-1").unwrap().unwrap().content, "edited");
        assert!(store.get("w", "w-2").unwrap().is_some());
        assert_eq!(store.count("w").unwrap(), 215);
        // A missing page entry alone never removes a post.
        assert!(api.fail_next_lookup.lock().unwrap().is_none());
    }

    #[test]
    fn a_missing_drop_leaves_the_cache_without_a_permanent_tombstone() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let hidden = api.drops.lock().unwrap().remove(1);
        api.add("w", 3);
        live.handle(&mut store, &Inbound::ResyncRequired).unwrap();
        assert_eq!(store.count("w").unwrap(), 12);
        assert!(store.get("w", &hidden.id).unwrap().is_none());
        api.drops.lock().unwrap().push(hidden);
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert!(store.get("w", "w-2").unwrap().is_some());
    }

    #[test]
    fn prev_serial_reveals_and_repairs_a_gap() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let missed = api.add("w", 4);
        let s = api.add("w", 1)[0];
        let Inbound::Drop { wave_id, drop, .. } = frame(&api, "w", s) else {
            panic!()
        };
        let ev = Inbound::Drop {
            wave_id,
            drop,
            prev_serial: Some(Some(*missed.last().unwrap())),
        };
        live.handle(&mut store, &ev).unwrap();
        assert_eq!(live.stats.gaps_repaired, 1);
        assert!(missed.iter().all(|m| store.holds_serial("w", *m).unwrap()));
        assert_eq!(store.coverage("w").unwrap().len(), 1);
    }

    /// `lose` makes the client miss a posted drop. The next pushed drop,
    /// without a previous serial, must bring the missed one in.
    fn next_drop_fetches_what_was_missed(
        lose: impl for<'a> Fn(&'a FakeApi, &mut LiveSync<'a>, &mut Store, i64),
    ) {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let missed = api.add("w", 1)[0];
        lose(&api, &mut live, &mut store, missed);
        assert!(!store.holds_serial("w", missed).unwrap());
        let next = api.add("w", 1)[0];
        let e = live.handle(&mut store, &frame(&api, "w", next)).unwrap();
        assert!(matches!(e, Effect::Stored { new: true, .. }));
        assert!(store.holds_serial("w", missed).unwrap(), "fetched");
        assert_eq!(store.count("w").unwrap(), 12);
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        // Caught up again: the next push needs no fetch.
        let calls = *api.calls.lock().unwrap();
        let after = api.add("w", 1)[0];
        live.handle(&mut store, &frame(&api, "w", after)).unwrap();
        assert_eq!(*api.calls.lock().unwrap(), calls);
    }

    #[test]
    fn a_failed_catch_up_is_repeated() {
        next_drop_fetches_what_was_missed(|api, live, store, _| {
            *api.fail_next_drops.lock().unwrap() = Some(ApiError::Network("down".into()));
            live.handle(store, &Inbound::Reconnected).unwrap_err();
        });
    }

    #[test]
    fn a_restart_does_not_hide_what_was_missed() {
        next_drop_fetches_what_was_missed(|api, live, _, _| {
            *live = LiveSync::new(api, "w");
        });
    }

    fn offline() -> ApiError {
        ApiError::Network("offline".into())
    }

    fn http(status: u16) -> ApiError {
        ApiError::Http {
            status,
            body: String::new(),
        }
    }

    fn unreadable() -> ApiError {
        ApiError::Decode("bad record".into())
    }

    fn edit(api: &FakeApi, i: usize) -> String {
        let mut drops = api.drops.lock().unwrap();
        drops[i].content = "edited".into();
        drops[i].updated_at = Some(1_000_000);
        drops[i].id.clone()
    }

    fn content(store: &Store, id: &str) -> String {
        store.get("w", id).unwrap().unwrap().content
    }

    /// Pushes one new drop whose frame says it follows the last one.
    fn push_next(
        api: &FakeApi,
        live: &mut LiveSync,
        store: &mut Store,
    ) -> Result<Effect, SyncError> {
        let last = api.drops.lock().unwrap().last().unwrap().serial_no;
        let mut ev = frame(api, "w", api.add("w", 1)[0]);
        if let Inbound::Drop { prev_serial, .. } = &mut ev {
            *prev_serial = Some(Some(last));
        }
        live.handle(store, &ev)
    }

    /// Ten drops held, one of them edited, 205 new ones; the page of older
    /// drops keeps failing. New drops must arrive, and the edit once the
    /// page works again.
    fn new_drops_do_not_wait_for_the_refresh(restart: bool) {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let edited = edit(&api, 0);
        api.add("w", 205);
        *api.fail_older.lock().unwrap() = Some((None, offline));
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        assert_eq!(store.count("w").unwrap(), 215);
        for _ in 0..20 {
            push_next(&api, &mut live, &mut store).unwrap();
        }
        assert_eq!(store.count("w").unwrap(), 235);
        assert_ne!(content(&store, &edited), "edited");
        *api.fail_older.lock().unwrap() = None;
        if restart {
            live = LiveSync::new(&api, "w");
        }
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert_eq!(content(&store, &edited), "edited");
        assert_eq!(store.count("w").unwrap(), 235);
        assert_eq!(store.coverage("w").unwrap().len(), 1);
    }

    #[test]
    fn a_failing_refresh_does_not_hold_up_new_drops() {
        new_drops_do_not_wait_for_the_refresh(false);
    }

    #[test]
    fn a_failing_refresh_is_not_forgotten_after_a_restart() {
        new_drops_do_not_wait_for_the_refresh(true);
    }

    #[test]
    fn a_kept_point_does_not_hide_a_later_edit_after_a_restart() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        api.add("w", 5);
        *api.fail_older.lock().unwrap() = Some((None, offline));
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        // The app is closed here; the newest drop it holds is edited.
        *api.fail_older.lock().unwrap() = None;
        let edited = edit(&api, 14);
        let mut live = LiveSync::new(&api, "w");
        push_next(&api, &mut live, &mut store).unwrap();
        assert_eq!(content(&store, &edited), "edited");
    }

    /// Only answers that another try is not expected to change use up a page.
    #[test]
    fn a_refused_page_gives_way_to_the_newest_one() {
        for refusal in [unreadable, || http(404)] {
            let api = FakeApi::default();
            let old = api.add("w", 10)[9];
            let mut store = Store::open_in_memory().unwrap();
            let mut live = LiveSync::new(&api, "w");
            live.resync(&mut store).unwrap();
            api.add("w", 5);
            *api.fail_older.lock().unwrap() = Some((Some(old + 1), refusal));
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            for _ in 2..MAX_REFUSALS {
                for fail in [|| http(503), refusal] {
                    *api.fail_older.lock().unwrap() = Some((Some(old + 1), fail));
                    live.page_wait.until = Some(Instant::now());
                    push_next(&api, &mut live, &mut store).unwrap();
                    assert_eq!(store.refresh_points("w").unwrap(), [old]);
                }
            }
            live.page_wait.until = Some(Instant::now());
            push_next(&api, &mut live, &mut store).unwrap();
            let last = api.drops.lock().unwrap().last().unwrap().serial_no;
            assert_eq!(store.refresh_points("w").unwrap(), [last]);
            assert!(live.tries.is_empty());
            let edited = edit(&api, 0);
            live.handle(&mut store, &Inbound::Reconnected).unwrap();
            assert_eq!(content(&store, &edited), "edited");
            assert!(store.refresh_points("w").unwrap().is_empty());
        }
    }

    #[test]
    fn the_first_drop_after_an_outage_brings_the_edit() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let edited = edit(&api, 0);
        *api.fail_next_drops.lock().unwrap() = Some(offline());
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        for _ in 0..5 {
            *api.fail_next_drops.lock().unwrap() = Some(offline());
            let s = api.add("w", 1)[0];
            live.handle(&mut store, &frame(&api, "w", s)).unwrap_err();
        }
        let s = api.add("w", 1)[0];
        live.handle(&mut store, &frame(&api, "w", s)).unwrap();
        assert_eq!(content(&store, &edited), "edited");
        assert_eq!(store.count("w").unwrap(), 16);
    }

    #[test]
    fn one_broken_page_does_not_turn_saved_drops_into_errors() {
        let api = FakeApi::default();
        let first = api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        // An older page is still to be read when this one breaks.
        store.add_refresh_point("w", first[4]).unwrap();
        let old = edit(&api, 0);
        *api.fail_older.lock().unwrap() = Some((Some(first[9] + 1), || http(500)));
        api.add("w", 5);
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        assert_eq!(content(&store, &old), "edited");
        assert_eq!(store.refresh_points("w").unwrap(), [first[9]]);
        // No other try before the delay is over.
        assert!(live.page_wait.until.is_some());
        live.page_wait.until = Some(Instant::now() + Duration::from_secs(60));
        let calls = *api.calls.lock().unwrap();
        for _ in 0..5 {
            let s = api.add("w", 1)[0];
            live.handle(&mut store, &frame(&api, "w", s)).unwrap();
        }
        assert_eq!(*api.calls.lock().unwrap(), calls);
        assert_eq!(store.count("w").unwrap(), 20);
        // It is kept however often it fails, and read when it works again.
        for _ in 0..2 * MAX_REFUSALS {
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            assert!(store.refresh_points("w").unwrap().contains(&first[9]));
        }
        *api.fail_older.lock().unwrap() = None;
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert!(store.refresh_points("w").unwrap().is_empty());
    }

    #[test]
    fn an_unreadable_newest_page_is_tried_again() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let edited = edit(&api, 0);
        *api.fail_older.lock().unwrap() = Some((None, unreadable));
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        *api.fail_older.lock().unwrap() = None;
        live.page_wait.until = Some(Instant::now());
        let s = api.add("w", 1)[0];
        live.handle(&mut store, &frame(&api, "w", s)).unwrap();
        assert_eq!(content(&store, &edited), "edited");
    }

    #[test]
    fn many_outages_give_up_pages_that_newer_ones_cover() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let edited = edit(&api, 0);
        api.add("w", 205);
        *api.fail_older.lock().unwrap() = Some((None, || http(503)));
        for _ in 0..30 {
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            // Serials are shared by all waves.
            api.add("other", 400);
            api.add("w", 1);
        }
        let points = store.refresh_points("w").unwrap();
        assert_eq!(points.len(), MAX_REFRESH_POINTS);
        assert!(live.tries.keys().eq(&points), "no counter without a page");
        *api.fail_older.lock().unwrap() = None;
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert_eq!(content(&store, &edited), "edited");
        assert_eq!(store.count("w").unwrap(), 245);
        assert!(store.refresh_points("w").unwrap().is_empty());
        assert!(live.tries.is_empty());
    }

    /// The page with the edit fails eleven times while new drops arrive,
    /// then the app is closed and opened again.
    fn a_long_interruption_keeps_the_page(name: &str, fail: fn() -> ApiError) {
        let dir = std::env::temp_dir().join(format!("client-core-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.db");
        let api = FakeApi::default();
        let old = api.add("w", 10)[9];
        let mut store = Store::open(&path).unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let edited = edit(&api, 0);
        api.add("w", 205);
        *api.fail_older.lock().unwrap() = Some((Some(old + 1), fail));
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        assert_eq!(store.count("w").unwrap(), 215, "{name}");
        for i in 0..10 {
            live.page_wait.until = Some(Instant::now());
            if i % 2 == 0 {
                push_next(&api, &mut live, &mut store).unwrap();
            } else {
                let s = api.add("w", 1)[0];
                live.handle(&mut store, &frame(&api, "w", s)).unwrap();
            }
            assert_eq!(store.count("w").unwrap(), 216 + i, "{name}");
        }
        assert_eq!(*api.older_failed.lock().unwrap(), 11, "{name}");
        assert_ne!(content(&store, &edited), "edited");
        drop(store);
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.refresh_points("w").unwrap(), [old], "{name}");
        *api.fail_older.lock().unwrap() = None;
        let mut live = LiveSync::new(&api, "w");
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert_eq!(content(&store, &edited), "edited", "{name}");
        assert_eq!(store.count("w").unwrap(), 225, "{name}");
        assert!(store.refresh_points("w").unwrap().is_empty(), "{name}");
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_page_survives_a_long_interruption_and_a_reopened_store() {
        a_long_interruption_keeps_the_page("live-429", || http(429));
        a_long_interruption_keeps_the_page("live-500", || http(500));
        a_long_interruption_keeps_the_page("live-503", || http(503));
        a_long_interruption_keeps_the_page("live-401", || http(401));
        a_long_interruption_keeps_the_page("live-offline", offline);
    }

    #[test]
    fn the_delay_between_tries_grows_to_thirty_seconds() {
        let delays = [0, 1, 2, 3, 4, 5, 6, 1000].map(|n| delay(n).as_secs());
        assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30, 30]);
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        *api.fail_older.lock().unwrap() = Some((None, || http(429)));
        // Every failure lengthens it, after a reconnect or a drop.
        for (i, seconds) in [1, 2, 4, 8].into_iter().enumerate() {
            let before = Instant::now();
            if i % 2 == 0 {
                live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            } else {
                live.page_wait.until = Some(before);
                push_next(&api, &mut live, &mut store).unwrap();
            }
            let until = live.page_wait.until.unwrap();
            assert!(until >= before + Duration::from_secs(seconds));
            assert!(until <= Instant::now() + Duration::from_secs(seconds));
        }
    }

    #[test]
    fn new_drops_do_not_shorten_the_wait_for_an_old_page() {
        for fail in [|| http(429), || http(503), offline, unreadable] {
            let api = FakeApi::default();
            api.add("w", 10);
            let mut store = Store::open_in_memory().unwrap();
            let mut live = LiveSync::new(&api, "w");
            live.resync(&mut store).unwrap();
            let edited = edit(&api, 0);
            api.add("w", 205);
            *api.fail_older.lock().unwrap() = Some((None, fail));
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            live.page_wait.until = Some(Instant::now() + Duration::from_secs(60));
            let wait = live.page_wait;
            let reads = *api.older_failed.lock().unwrap();
            assert_eq!(live.catch_up_wait, Wait::default());
            for i in 0..8 {
                // Something is missed, in one of four ways.
                let missed = api.add("w", 1)[0];
                match i % 4 {
                    0 => {
                        live.handle(&mut store, &Inbound::Other("unparseable".into()))
                            .unwrap();
                    }
                    1 => {
                        *api.fail_next_lookup.lock().unwrap() = Some(fail());
                        let ev = Inbound::DropRef {
                            wave_id: "w".into(),
                            drop_id: format!("w-{missed}"),
                            serial_no: missed,
                            update_type: "DROP_UPDATE".into(),
                        };
                        live.handle(&mut store, &ev).unwrap_err();
                    }
                    2 => {
                        live.handle(&mut store, &Inbound::ResyncRequired).unwrap();
                    }
                    _ => {
                        *api.fail_next_drops.lock().unwrap() = Some(fail());
                        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
                        live.catch_up_wait.until = Some(Instant::now());
                    }
                }
                // The next drop, without and with `prev_serial_no`.
                if i < 4 {
                    let s = api.add("w", 1)[0];
                    live.handle(&mut store, &frame(&api, "w", s)).unwrap();
                } else {
                    push_next(&api, &mut live, &mut store).unwrap();
                }
                let last = api.drops.lock().unwrap().last().unwrap().serial_no;
                assert_eq!(store.coverage("w").unwrap().last().unwrap().1, last);
                assert!(store.holds_serial("w", missed).unwrap());
                assert_eq!(live.catch_up_wait, Wait::default());
                assert_eq!(live.page_wait, wait);
                assert_eq!(*api.older_failed.lock().unwrap(), reads);
            }
            // Once it is over, a catch-up is followed by one more try.
            live.page_wait.until = Some(Instant::now());
            live.handle(&mut store, &Inbound::Other("unparseable".into()))
                .unwrap();
            let s = api.add("w", 1)[0];
            live.handle(&mut store, &frame(&api, "w", s)).unwrap();
            assert!(*api.older_failed.lock().unwrap() > reads);
            assert_eq!(live.page_wait.failures, 2);
            assert!(!live.page_wait.is_over());
            // The page works again.
            *api.fail_older.lock().unwrap() = None;
            live.page_wait.until = Some(Instant::now());
            let s = api.add("w", 1)[0];
            live.handle(&mut store, &frame(&api, "w", s)).unwrap();
            assert_eq!(content(&store, &edited), "edited");
            assert!(store.refresh_points("w").unwrap().is_empty());
            assert!(live.tries.is_empty());
            assert_eq!(live.page_wait, Wait::default());
        }
    }

    #[test]
    fn a_page_that_cannot_be_saved_waits_too() {
        let dir =
            std::env::temp_dir().join(format!("client-core-live-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.db");
        let api = FakeApi::default();
        let old = api.add("w", 10)[9];
        let mut store = Store::open(&path).unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let edited = edit(&api, 0);
        api.add("w", 205);
        let other = rusqlite::Connection::open(&path).unwrap();
        other
            .execute_batch(&format!(
                "CREATE TRIGGER no_room BEFORE INSERT ON drops WHEN NEW.id='{edited}'
                 BEGIN SELECT RAISE(ABORT, 'no room'); END"
            ))
            .unwrap();
        let e = live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        assert!(matches!(e, SyncError::Store(_)));
        assert_eq!(live.page_wait.failures, 1);
        assert_eq!(store.refresh_points("w").unwrap(), [old]);
        live.page_wait.until = Some(Instant::now() + Duration::from_secs(60));
        let calls = *api.calls.lock().unwrap();
        push_next(&api, &mut live, &mut store).unwrap();
        assert_eq!(*api.calls.lock().unwrap(), calls);
        other.execute_batch("DROP TRIGGER no_room").unwrap();
        live.page_wait.until = Some(Instant::now());
        push_next(&api, &mut live, &mut store).unwrap();
        assert_eq!(content(&store, &edited), "edited");
        assert!(store.refresh_points("w").unwrap().is_empty());
        drop((store, other));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_catch_up_waits_on_its_own() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        for failures in 1..4 {
            *api.fail_next_drops.lock().unwrap() = Some(http(503));
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            assert_eq!(live.catch_up_wait.failures, failures);
        }
        assert_eq!(live.page_wait, Wait::default());
        // A drop with `prev_serial_no` waits, one without it does not.
        live.catch_up_wait.until = Some(Instant::now() + Duration::from_secs(60));
        let calls = *api.calls.lock().unwrap();
        push_next(&api, &mut live, &mut store).unwrap();
        assert_eq!(*api.calls.lock().unwrap(), calls);
        let s = api.add("w", 1)[0];
        live.handle(&mut store, &frame(&api, "w", s)).unwrap();
        assert!(*api.calls.lock().unwrap() > calls);
        assert_eq!(live.catch_up_wait, Wait::default());
        assert!(store.refresh_points("w").unwrap().is_empty());
    }

    #[test]
    fn a_page_is_kept_until_its_missing_drops_were_checked() {
        for fail in [offline, || http(503), || http(408)] {
            let api = FakeApi::default();
            let old = api.add("w", 10)[9];
            let mut store = Store::open_in_memory().unwrap();
            let mut live = LiveSync::new(&api, "w");
            live.resync(&mut store).unwrap();
            let hidden = api.drops.lock().unwrap().remove(1);
            api.add("w", 205);
            *api.fail_next_lookup.lock().unwrap() = Some(fail());
            live.handle(&mut store, &Inbound::Reconnected).unwrap();
            assert!(store.get("w", &hidden.id).unwrap().is_some());
            assert_eq!(store.refresh_points("w").unwrap(), [old]);
            // This waits like any other failure.
            assert_eq!(live.page_wait.failures, 1);
            live.page_wait.until = Some(Instant::now() + Duration::from_secs(60));
            push_next(&api, &mut live, &mut store).unwrap();
            assert!(store.get("w", &hidden.id).unwrap().is_some());
            live.page_wait.until = Some(Instant::now());
            push_next(&api, &mut live, &mut store).unwrap();
            assert!(store.get("w", &hidden.id).unwrap().is_none());
            assert!(store.refresh_points("w").unwrap().is_empty());
        }
    }

    #[test]
    fn a_page_that_failed_often_still_gets_its_turn() {
        let api = FakeApi::default();
        let old = api.add("w", 10)[9];
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let edited = edit(&api, 0);
        let new = api.add("w", 5)[4];
        *api.fail_older.lock().unwrap() = Some((None, || http(503)));
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        for _ in 0..5 {
            live.page_wait.until = Some(Instant::now());
            push_next(&api, &mut live, &mut store).unwrap();
        }
        store.add_refresh_point("w", new).unwrap();
        *api.fail_older.lock().unwrap() = Some((Some(new + 1), offline));
        for _ in 0..2 {
            live.page_wait.until = Some(Instant::now());
            push_next(&api, &mut live, &mut store).unwrap();
        }
        assert_eq!(content(&store, &edited), "edited");
        assert!(!store.refresh_points("w").unwrap().contains(&old));
    }

    #[test]
    fn a_page_that_keeps_timing_out_lets_the_others_have_a_turn() {
        for fail in [offline, || http(429)] {
            let api = FakeApi::default();
            let first = api.add("w", 10);
            let mut store = Store::open_in_memory().unwrap();
            let mut live = LiveSync::new(&api, "w");
            live.resync(&mut store).unwrap();
            store.add_refresh_point("w", first[2]).unwrap();
            store.add_refresh_point("w", first[4]).unwrap();
            let edited = edit(&api, 0);
            *api.fail_older.lock().unwrap() = Some((Some(first[9] + 1), fail));
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            assert_eq!(store.refresh_points("w").unwrap().len(), 3);
            live.page_wait.until = Some(Instant::now());
            push_next(&api, &mut live, &mut store).unwrap();
            assert_eq!(content(&store, &edited), "edited");
            assert_eq!(store.refresh_points("w").unwrap(), [first[9]]);
        }
    }

    #[test]
    fn a_failed_reference_fetch_is_caught_up() {
        next_drop_fetches_what_was_missed(|api, live, store, serial_no| {
            *api.fail_next_lookup.lock().unwrap() = Some(ApiError::Network("down".into()));
            let ev = Inbound::DropRef {
                wave_id: "w".into(),
                drop_id: format!("w-{serial_no}"),
                serial_no,
                update_type: "DROP_UPDATE".into(),
            };
            live.handle(store, &ev).unwrap_err();
        });
    }

    #[test]
    fn an_unreadable_drop_frame_is_caught_up() {
        for text in [
            r#"{"type":"DROP_UPDATE","data":{}}"#,
            r#"{"type":"DROP_UPDATE_REF","data":{}}"#,
            r#"{"type":"DROP_UPD"#,
        ] {
            next_drop_fetches_what_was_missed(|_, live, store, _| {
                for ev in crate::transport::decode_frame(text) {
                    assert_eq!(live.handle(store, &ev).unwrap(), Effect::Other);
                }
            });
        }
    }

    #[test]
    fn a_drop_pushed_while_the_catch_up_still_fails_leaves_no_false_coverage() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let before = store.coverage("w").unwrap();
        let missed = api.add("w", 1)[0];
        let next = api.add("w", 1)[0];
        let ev = frame(&api, "w", next);
        for ev in [&Inbound::ResyncRequired, &ev] {
            *api.fail_next_drops.lock().unwrap() = Some(ApiError::Network("down".into()));
            live.handle(&mut store, ev).unwrap_err();
        }
        assert!(store.holds_serial("w", next).unwrap(), "the drop is kept");
        assert_eq!(store.coverage("w").unwrap(), before);
        live.resync(&mut store).unwrap();
        assert!(store.holds_serial("w", missed).unwrap());
    }

    /// Ten drops in a store on disk, the first edited while offline, 205 new
    /// ones. Twelve reconnects fail on the old page (or on every older page),
    /// with three pushes after each. The store is closed and reopened, in
    /// the middle too when `twice`. Then the pages work again.
    fn second_check(name: &str, error: fn() -> ApiError, all: bool, twice: bool) -> (usize, usize, usize, bool, usize) {
        let dir = std::env::temp_dir().join(format!("second-check-{name}-{all}-{twice}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.db");
        let api = FakeApi::default();
        let old = api.add("w", 10)[9];
        let mut store = Store::open(&path).unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let id = {
            let mut drops = api.drops.lock().unwrap();
            drops[0].content = "edited".into();
            drops[0].updated_at = Some(1_000_000);
            drops[0].id.clone()
        };
        api.add("w", 205);
        *api.fail_older.lock().unwrap() = Some((if all { None } else { Some(old + 1) }, error));
        let (mut late, mut push_errors, mut failed) = (0, 0, 0);
        for round in 0..12 {
            failed += usize::from(live.handle(&mut store, &Inbound::Reconnected).is_err());
            for _ in 0..3 {
                let last = api.drops.lock().unwrap().last().unwrap().serial_no;
                let serial = api.add("w", 1)[0];
                let mut ev = frame(&api, "w", serial);
                if let Inbound::Drop { prev_serial, .. } = &mut ev {
                    *prev_serial = Some(Some(last));
                }
                push_errors += usize::from(live.handle(&mut store, &ev).is_err());
            }
            let there = api.drops.lock().unwrap().len();
            late += there - store.count("w").unwrap() as usize;
            if twice && round == 5 {
                drop(store);
                store = Store::open(&path).unwrap();
                live = LiveSync::new(&api, "w");
            }
        }
        drop(store);
        let mut store = Store::open(&path).unwrap();
        *api.fail_older.lock().unwrap() = None;
        let mut live = LiveSync::new(&api, "w");
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        let edited = store.get("w", &id).unwrap().unwrap().content == "edited";
        let left = store.refresh_points("w").unwrap().len();
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
        (failed, late, push_errors, edited, left)
    }

    #[test]
    fn second_check_grid() {
        let kinds: [(&str, fn() -> ApiError); 4] = [
            ("429", || ApiError::Http { status: 429, body: String::new() }),
            ("500", || ApiError::Http { status: 500, body: String::new() }),
            ("503", || ApiError::Http { status: 503, body: String::new() }),
            ("network", || ApiError::Network("offline".into())),
        ];
        let mut bad = 0;
        for (name, error) in kinds {
            for all in [false, true] {
                for twice in [false, true] {
                    let r = second_check(name, error, all, twice);
                    println!("GRID {name} all_pages={all} reopened_twice={twice}: failed_reconnects={} late={} push_errors={} edit_arrives={} points_left={}", r.0, r.1, r.2, r.3, r.4);
                    bad += usize::from(r != (12, 0, 0, true, 0));
                }
            }
        }
        assert_eq!(bad, 0);
    }

    /// The old page fails for four seconds. Every 0.1 seconds a disturbance
    /// and a new drop arrive. Then the page works again; nobody reconnects.
    /// Tries are due at 0, 1, 3 and 7 seconds.
    fn wait_check(error: fn() -> ApiError, prev: bool, disturb: Inbound) -> (usize, usize, f32, usize) {
        let api = FakeApi::default();
        let old = api.add("w", 10)[9];
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let id = {
            let mut drops = api.drops.lock().unwrap();
            drops[0].content = "edited".into();
            drops[0].updated_at = Some(1_000_000);
            drops[0].id.clone()
        };
        api.add("w", 205);
        *api.fail_older.lock().unwrap() = Some((Some(old + 1), error));
        let start = Instant::now();
        let _ = live.handle(&mut store, &Inbound::Reconnected);
        let mut late = 0;
        let mut arrived = f32::NAN;
        while start.elapsed() < Duration::from_secs(12) {
            if start.elapsed() > Duration::from_secs(4) {
                *api.fail_older.lock().unwrap() = None;
            }
            let _ = live.handle(&mut store, &disturb);
            let last = api.drops.lock().unwrap().last().unwrap().serial_no;
            let serial = api.add("w", 1)[0];
            let mut ev = frame(&api, "w", serial);
            if let Inbound::Drop { prev_serial, .. } = &mut ev {
                *prev_serial = prev.then_some(Some(last));
            }
            live.handle(&mut store, &ev).unwrap();
            let there = api.drops.lock().unwrap().len();
            late += there - store.count("w").unwrap() as usize;
            if store.get("w", &id).unwrap().unwrap().content == "edited" {
                arrived = start.elapsed().as_secs_f32();
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let failed = *api.older_failed.lock().unwrap() as usize;
        // Without another disturbance the next drop finds nothing left.
        std::thread::sleep(Duration::from_millis(50));
        let left = store.refresh_points("w").unwrap().iter().filter(|p| **p == old).count();
        (failed, late, arrived, left)
    }

    #[test]
    fn wait_check_grid() {
        let kinds: [(&str, fn() -> ApiError); 3] = [
            ("429", || ApiError::Http { status: 429, body: String::new() }),
            ("503", || ApiError::Http { status: 503, body: String::new() }),
            ("network", || ApiError::Network("offline".into())),
        ];
        let mut runs = Vec::new();
        for (name, error) in kinds {
            for prev in [false, true] {
                for (what, disturb) in [
                    ("unreadable", Inbound::Other("unparseable".into())),
                    ("resync", Inbound::ResyncRequired),
                ] {
                    runs.push((name, prev, what, std::thread::spawn(move || wait_check(error, prev, disturb))));
                }
            }
        }
        let mut bad = 0;
        for (name, prev, what, run) in runs {
            let (failed, late, arrived, left) = run.join().unwrap();
            // Three tries fail; the fourth, after about 7 seconds, works.
            let good = failed == 3 && late == 0 && (6.5..9.5).contains(&arrived) && left == 0;
            println!("CLOCK {name} prev={prev} {what}: failed_reads={failed} late={late} edit_after={arrived:.1}s old_point_left={left} good={good}");
            bad += usize::from(!good);
        }
        assert_eq!(bad, 0);
    }
}
