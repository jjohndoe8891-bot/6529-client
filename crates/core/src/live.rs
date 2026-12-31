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
//! - Before the first catch-up, and after a failed catch-up, a failed fetch
//!   or a frame that cannot be read, the next drop without that field runs a
//!   catch-up. A drop with that field does so too, but waits up to 30
//!   seconds after a failed try.
//! - A page of older drops that could not be read again for edits is tried
//!   later, also after a restart. New drops do not wait for it.

use crate::api::{Api, ApiError, DropRecord};
use crate::outbox;
use crate::store::Store;
use crate::sync::{Live, SyncError, Syncer};
use crate::transport::Inbound;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Pages to read again per wave; the oldest is given up first.
const MAX_REFRESH_POINTS: usize = 8;
/// After this many error answers a page is given up. The newest page takes
/// its place, if that is another one.
const MAX_REFUSALS: u32 = 8;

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
    /// Error answers per page.
    refused: BTreeMap<i64, u32>,
    failures: u32,
    /// What an earlier failure left over is not tried again before this.
    retry_at: Option<Instant>,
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
            refused: BTreeMap::new(),
            failures: 0,
            retry_at: None,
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
        self.failures = 0;
        self.retry_at = None;
        if let Some(top) = store.coverage(&self.wave)?.last().map(|r| r.1) {
            store.add_refresh_point(&self.wave, top)?;
            let points = store.refresh_points(&self.wave)?;
            if points.len() > MAX_REFRESH_POINTS {
                store.remove_refresh_point(&self.wave, points[0])?;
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
            self.failures = 0;
            self.retry_at = None;
            self.stats.resyncs += 1;
        } else {
            self.wait();
        }
        done
    }

    /// Reads the page that ends at each kept point again, newest first. A
    /// point is kept until its page was read.
    fn refresh(&mut self, store: &mut Store) -> Result<usize, SyncError> {
        let mut inserted = 0;
        let mut failed = None;
        for top in store.refresh_points(&self.wave)?.into_iter().rev() {
            match self.syncer.refresh_recent(store, &self.wave, top) {
                Ok(n) => inserted += n,
                Err(SyncError::Api(e)) => {
                    let offline = matches!(e, ApiError::Network(_));
                    let unreadable = matches!(e, ApiError::Decode(_));
                    failed = Some(e);
                    if offline {
                        break;
                    }
                    let refused = self.refused.entry(top).or_default();
                    *refused += 1;
                    let end = store.coverage(&self.wave)?.last().map(|r| r.1);
                    let newer = end.filter(|e| *e > top);
                    let replace = unreadable && newer.is_some();
                    if !replace && *refused < MAX_REFUSALS {
                        continue;
                    }
                    if let Some(newer) = newer {
                        store.add_refresh_point(&self.wave, newer)?;
                    }
                }
                Err(e) => return Err(e),
            }
            store.remove_refresh_point(&self.wave, top)?;
            self.refused.remove(&top);
        }
        if let Some(e) = failed {
            self.wait();
            return Err(e.into());
        }
        self.stale = false;
        self.failures = 0;
        self.retry_at = None;
        Ok(inserted)
    }

    fn wait(&mut self) {
        let delay = Duration::from_secs((1 << self.failures.min(5)).min(30));
        self.failures += 1;
        self.retry_at = Some(Instant::now() + delay);
    }

    /// What earlier failures left over. The drop at hand is saved, so a
    /// failed request here is not its error.
    fn left_over(&mut self, store: &mut Store) -> Result<(), SyncError> {
        if !(self.behind || self.stale) || self.retry_at.is_some_and(|t| Instant::now() < t) {
            return Ok(());
        }
        let caught_up = if self.behind {
            self.catch_up(store).map(|_| ())
        } else {
            Ok(())
        };
        match caught_up.and_then(|()| self.refresh(store).map(|_| ())) {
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
            Inbound::Reconnected | Inbound::ResyncRequired => self.resync(store),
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

    #[test]
    fn an_unreadable_page_gives_way_to_the_newest_one() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        let last = api.add("w", 5)[4];
        *api.fail_older.lock().unwrap() = Some((None, unreadable));
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        assert_eq!(store.refresh_points("w").unwrap(), [last]);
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

    fn server_error() -> ApiError {
        ApiError::Http {
            status: 500,
            body: String::new(),
        }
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
        *api.fail_older.lock().unwrap() = Some((Some(first[9] + 1), server_error));
        api.add("w", 5);
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        assert_eq!(content(&store, &old), "edited");
        assert_eq!(store.refresh_points("w").unwrap(), [first[9]]);
        // No other try before the delay is over.
        assert!(live.retry_at.is_some());
        live.retry_at = Some(Instant::now() + Duration::from_secs(60));
        let calls = *api.calls.lock().unwrap();
        for _ in 0..5 {
            let s = api.add("w", 1)[0];
            live.handle(&mut store, &frame(&api, "w", s)).unwrap();
        }
        assert_eq!(*api.calls.lock().unwrap(), calls);
        assert_eq!(store.count("w").unwrap(), 20);
        // The page never works again: it is given up in the end.
        for _ in 2..MAX_REFUSALS {
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
            assert!(store.refresh_points("w").unwrap().contains(&first[9]));
        }
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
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
        live.retry_at = None;
        let s = api.add("w", 1)[0];
        live.handle(&mut store, &frame(&api, "w", s)).unwrap();
        assert_eq!(content(&store, &edited), "edited");
    }

    #[test]
    fn many_outages_keep_only_the_newest_points() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        *api.fail_older.lock().unwrap() = Some((None, offline));
        let mut tops = Vec::new();
        for _ in 0..30 {
            tops.push(store.coverage("w").unwrap().last().unwrap().1);
            api.add("w", 1);
            live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        }
        assert_eq!(store.count("w").unwrap(), 40);
        assert_eq!(
            store.refresh_points("w").unwrap(),
            tops[30 - MAX_REFRESH_POINTS..]
        );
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
}
