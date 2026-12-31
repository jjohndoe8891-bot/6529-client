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
//!   catch-up.

use crate::api::{Api, DropRecord};
use crate::outbox;
use crate::store::Store;
use crate::sync::{Live, SyncError, Syncer};
use crate::transport::Inbound;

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
        }
    }

    /// Catches up and repairs every gap.
    pub fn resync(&mut self, store: &mut Store) -> Result<Effect, SyncError> {
        self.behind = true;
        let previous = store.coverage(&self.wave)?.last().map(|r| r.1);
        // Refresh first. The catch-up moves the coverage this page starts from.
        let mut refreshed = 0;
        if let Some(top) = previous {
            refreshed = self.syncer.refresh_recent(store, &self.wave, top)?;
        }
        let mut r = self.syncer.catch_up(store, &self.wave)?;
        let g = self.syncer.repair_gaps(store, &self.wave)?;
        r.inserted += g.inserted + refreshed;
        self.behind = false;
        self.stats.resyncs += 1;
        Ok(Effect::Resynced {
            inserted: r.inserted,
        })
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
        let ranges = store.coverage(&self.wave)?;
        let Some(&(_, top)) = ranges.last() else {
            // Nothing known yet: take the drop, then catch up around it.
            store.merge(&self.wave, std::slice::from_ref(d))?;
            self.resync(store)?;
            return Ok(stored);
        };
        let prev = match prev {
            Some(p) => p,
            None if d.serial_no > top && self.behind => {
                // Something below it may be missing: keep the drop, and let
                // the catch-up extend the known range.
                store.merge(&self.wave, std::slice::from_ref(d))?;
                outbox::reconcile(store, std::slice::from_ref(d))?;
                self.resync(store)?;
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
                        self.behind = true;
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
                self.behind = true;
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

    fn refresh_after_burst(fail: bool) {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        {
            let mut drops = api.drops.lock().unwrap();
            drops[0].content = "edited".into();
            drops[0].updated_at = Some(100_000);
        }
        api.add("w", 205);
        *api.fail_refresh.lock().unwrap() = fail;
        assert_eq!(
            live.handle(&mut store, &Inbound::Reconnected).is_err(),
            fail
        );
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert_eq!(store.get("w", "w-1").unwrap().unwrap().content, "edited");
    }

    #[test]
    fn refresh_after_a_burst() {
        refresh_after_burst(false);
    }

    #[test]
    fn refresh_after_a_burst_and_a_failed_refresh() {
        refresh_after_burst(true);
    }

    /// The refresh fails once. A later reconnect must still bring the edit in,
    /// with the same `LiveSync` or after a restart.
    fn edit_after_a_failed_refresh(restart: bool) {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        {
            let mut drops = api.drops.lock().unwrap();
            drops[0].content = "edited".into();
            drops[0].updated_at = Some(100_000);
        }
        api.add("w", 205);
        *api.fail_refresh.lock().unwrap() = true;
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        if restart {
            live = LiveSync::new(&api, "w");
        }
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert_eq!(store.count("w").unwrap(), 215);
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        assert_eq!(store.get("w", "w-1").unwrap().unwrap().content, "edited");
    }

    #[test]
    fn an_edit_survives_a_failed_refresh() {
        edit_after_a_failed_refresh(false);
    }

    #[test]
    fn an_edit_survives_a_failed_refresh_and_a_restart() {
        edit_after_a_failed_refresh(true);
    }

    /// After the failed refresh a pushed drop names its predecessor, so the
    /// known range grows without a catch-up.
    #[test]
    fn an_edit_survives_a_failed_refresh_and_a_drop_with_prev() {
        let api = FakeApi::default();
        api.add("w", 10);
        let mut store = Store::open_in_memory().unwrap();
        let mut live = LiveSync::new(&api, "w");
        live.resync(&mut store).unwrap();
        {
            let mut drops = api.drops.lock().unwrap();
            drops[0].content = "edited".into();
            drops[0].updated_at = Some(100_000);
        }
        api.add("w", 205);
        *api.fail_refresh.lock().unwrap() = true;
        live.handle(&mut store, &Inbound::Reconnected).unwrap_err();
        api.add("w", 1);
        let d = api.drops.lock().unwrap().last().unwrap().clone();
        live.handle(
            &mut store,
            &Inbound::Drop {
                wave_id: "w".into(),
                prev_serial: Some(Some(d.serial_no - 1)),
                drop: Box::new(d),
            },
        )
        .unwrap();
        live.handle(&mut store, &Inbound::Reconnected).unwrap();
        assert_eq!(store.count("w").unwrap(), 216);
        assert_eq!(store.get("w", "w-1").unwrap().unwrap().content, "edited");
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
}
