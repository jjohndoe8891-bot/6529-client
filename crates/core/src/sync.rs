//! Incremental sync by `serial_no`, with gap repair.
//!
//! The store records, per wave, the serial ranges it holds completely: every
//! surviving drop with a serial in `[lo, hi]` is local. Serials are global
//! across waves, so two ranges that do not overlap have unknown space
//! between them until it is fetched.
//!
//! - [`Syncer::catch_up`]: the first sync takes the newest page; later ones
//!   fetch `FIND_NEWER` pages from the top of the newest range.
//! - [`Syncer::backfill`]: `FIND_OLDER` pages below the lowest range.
//! - [`Syncer::apply_live`]: a pushed drop with its `prev_serial_no`
//!   (FRAME-CONTRACTS section 6) either extends a range or reveals a gap.
//! - [`Syncer::repair_gaps`]: fills every gap between ranges.
//!
//! A `FIND_NEWER` page holds the lowest drops above its anchor, so a page
//! is contiguous with the range it starts from.

use crate::api::{Api, ApiError, DropRecord, Page};
use crate::outbox;
use crate::store::{Store, StoreError};

/// A sync failure.
#[derive(Debug)]
pub enum SyncError {
    Api(ApiError),
    Store(StoreError),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Api(e) => write!(f, "{e}"),
            SyncError::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<ApiError> for SyncError {
    fn from(e: ApiError) -> Self {
        SyncError::Api(e)
    }
}

impl From<StoreError> for SyncError {
    fn from(e: StoreError) -> Self {
        SyncError::Store(e)
    }
}

/// What a sync call did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub pages: usize,
    pub fetched: usize,
    pub inserted: usize,
    pub updated: usize,
    /// Pending sends settled by their server copy.
    pub reconciled: usize,
    pub gaps_repaired: usize,
}

impl Report {
    fn add(&mut self, o: Report) {
        self.pages += o.pages;
        self.fetched += o.fetched;
        self.inserted += o.inserted;
        self.updated += o.updated;
        self.reconciled += o.reconciled;
        self.gaps_repaired += o.gaps_repaired;
    }
}

/// What a live drop meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Live {
    /// Contiguous with what the store holds; no fetch needed.
    Contiguous,
    /// Drops between `from` and `to` are missing; call `repair_gaps`.
    Gap { from: i64, to: i64 },
}

/// Syncs waves from an [`Api`] into a [`Store`].
pub struct Syncer<'a> {
    api: &'a dyn Api,
    pub page_size: u32,
}

impl std::fmt::Debug for Syncer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Syncer")
            .field("page_size", &self.page_size)
            .finish_non_exhaustive()
    }
}

impl<'a> Syncer<'a> {
    pub fn new(api: &'a dyn Api) -> Syncer<'a> {
        Syncer {
            api,
            page_size: 200,
        }
    }

    fn take(
        &self,
        store: &mut Store,
        wave: &str,
        drops: &[DropRecord],
    ) -> Result<Report, SyncError> {
        let stats = store.merge(wave, drops)?;
        let reconciled = outbox::reconcile(store, drops)?;
        Ok(Report {
            pages: 1,
            fetched: drops.len(),
            inserted: stats.inserted,
            updated: stats.updated,
            reconciled,
            gaps_repaired: 0,
        })
    }

    /// Brings the newest end of the wave up to date.
    pub fn catch_up(&self, store: &mut Store, wave: &str) -> Result<Report, SyncError> {
        let top = store.coverage(wave)?.last().map(|r| r.1);
        match top {
            Some(hi) => self.newer_from(store, wave, hi, None),
            None => {
                let drops = self.api.wave_drops(
                    wave,
                    Page::Newest {
                        limit: self.page_size,
                    },
                )?;
                let report = self.take(store, wave, &drops)?;
                let max = drops.iter().map(|d| d.serial_no).max().unwrap_or(0);
                let min = drops.iter().map(|d| d.serial_no).min().unwrap_or(0);
                let full = drops.len() as u32 >= self.page_size;
                // A short page is the whole wave.
                store.add_coverage(wave, if full { min } else { 0 }, max)?;
                Ok(report)
            }
        }
    }

    /// Revisit one page at the old watermark. Edits do not advance the
    /// serial and a burst of new posts can fill the entire newest page.
    pub(crate) fn refresh_recent(
        &self,
        store: &mut Store,
        wave: &str,
        top: i64,
    ) -> Result<usize, SyncError> {
        if top <= 0 {
            return Ok(0);
        }
        let serial = top.saturating_add(1);
        let cached = store.page(wave, Some(serial), self.page_size)?;
        let page = self.api.wave_drops(
            wave,
            Page::Older {
                serial,
                limit: self.page_size,
            },
        )?;
        let mut inserted = self.take(store, wave, &page)?.inserted;
        // A page omission can mean filtering or a short response. Bound the
        // extra requests even if the service returns an empty page.
        for old in cached
            .iter()
            .filter(|old| !page.iter().any(|d| d.id == old.id))
            .take(4)
        {
            match self.api.drop_by_id(&old.id) {
                Ok(d) if d.id == old.id && d.wave_id == wave && d.serial_no == old.serial_no => {
                    inserted += self.take(store, wave, &[d])?.inserted;
                }
                Err(ApiError::Http {
                    status: 404 | 410, ..
                }) => store.evict_revision(old)?,
                // No reliable answer. Keep the copy until a later refresh.
                _ => {}
            }
        }
        Ok(inserted)
    }

    /// `FIND_NEWER` pages from `from` until a short page, or until `until`.
    fn newer_from(
        &self,
        store: &mut Store,
        wave: &str,
        mut from: i64,
        until: Option<i64>,
    ) -> Result<Report, SyncError> {
        let mut report = Report::default();
        loop {
            let page = self.api.wave_drops(
                wave,
                Page::Newer {
                    serial: from,
                    limit: self.page_size,
                },
            )?;
            let drops: Vec<DropRecord> = page
                .iter()
                .filter(|d| d.serial_no > from)
                .cloned()
                .collect();
            report.add(self.take(store, wave, &drops)?);
            let max = drops.iter().map(|d| d.serial_no).max().unwrap_or(from);
            store.add_coverage(wave, from, max)?;
            let short = (page.len() as u32) < self.page_size;
            if short || drops.is_empty() || until.is_some_and(|u| max >= u) {
                return Ok(report);
            }
            from = max;
        }
    }

    /// Fetches up to `pages` pages of older history.
    pub fn backfill(
        &self,
        store: &mut Store,
        wave: &str,
        pages: usize,
    ) -> Result<Report, SyncError> {
        let mut report = Report::default();
        for _ in 0..pages {
            let Some(&(lo, _)) = store.coverage(wave)?.first() else {
                return self.catch_up(store, wave);
            };
            if lo <= 0 {
                break; // the whole history is local
            }
            let drops = self.api.wave_drops(
                wave,
                Page::Older {
                    serial: lo,
                    limit: self.page_size,
                },
            )?;
            let drops: Vec<DropRecord> = drops.into_iter().filter(|d| d.serial_no < lo).collect();
            report.add(self.take(store, wave, &drops)?);
            if (drops.len() as u32) < self.page_size {
                store.add_coverage(wave, 0, lo)?;
                break;
            }
            let min = drops.iter().map(|d| d.serial_no).min().unwrap_or(lo);
            store.add_coverage(wave, min, lo)?;
        }
        Ok(report)
    }

    /// Applies a pushed drop. `prev_serial` is the serial of the previous
    /// surviving drop in the wave, or `None` when there is none.
    pub fn apply_live(
        &self,
        store: &mut Store,
        wave: &str,
        drop: &DropRecord,
        prev_serial: Option<i64>,
    ) -> Result<Live, SyncError> {
        self.take(store, wave, std::slice::from_ref(drop))?;
        let ranges = store.coverage(wave)?;
        let top = ranges.last().map_or(0, |r| r.1);
        let Some(prev) = prev_serial else {
            store.add_coverage(wave, 0, drop.serial_no)?;
            return Ok(Live::Contiguous);
        };
        if ranges.iter().any(|&(lo, hi)| lo <= prev && prev <= hi)
            || store.holds_serial(wave, prev)?
        {
            store.add_coverage(wave, prev, drop.serial_no)?;
            return Ok(Live::Contiguous);
        }
        // The drop is known on its own; repair_gaps fills the space below it.
        store.add_coverage(wave, drop.serial_no, drop.serial_no)?;
        Ok(Live::Gap {
            from: top.min(prev),
            to: drop.serial_no,
        })
    }

    /// Fills every gap between known ranges.
    pub fn repair_gaps(&self, store: &mut Store, wave: &str) -> Result<Report, SyncError> {
        let mut report = Report::default();
        loop {
            let ranges = store.coverage(wave)?;
            let Some(w) = ranges.windows(2).next() else {
                return Ok(report);
            };
            let (gap_from, gap_to) = (w[0].1, w[1].0);
            let r = self.newer_from(store, wave, gap_from, Some(gap_to))?;
            report.add(r);
            report.gaps_repaired += 1;
            let after = store.coverage(wave)?;
            if after.len() >= ranges.len() {
                // No progress (the server returned nothing new): stop.
                return Ok(report);
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::api::{Nonce, Session};
    use std::sync::Mutex;

    /// A fake 6529.io: drops of several waves under one global serial counter.
    #[derive(Default)]
    pub struct FakeApi {
        pub drops: Mutex<Vec<DropRecord>>,
        pub serial: Mutex<i64>,
        pub calls: Mutex<usize>,
        pub created: Mutex<Vec<serde_json::Value>>,
        pub account: Mutex<Option<String>>,
        pub fail_next_create: Mutex<Option<ApiError>>,
        pub fail_next_drops: Mutex<Option<ApiError>>,
        pub fail_refresh: Mutex<bool>,
        pub fail_next_lookup: Mutex<Option<ApiError>>,
        /// Behave like a server before R11-5 (no client_drop_id).
        pub no_client_drop_id: Mutex<bool>,
    }

    impl FakeApi {
        pub fn add(&self, wave: &str, n: usize) -> Vec<i64> {
            let mut out = Vec::new();
            for _ in 0..n {
                let mut s = self.serial.lock().unwrap();
                *s += 1;
                // Another wave takes every third serial, so ours are sparse.
                if *s % 3 == 0 {
                    *s += 1;
                }
                let id = format!("{wave}-{s}");
                self.drops.lock().unwrap().push(DropRecord {
                    id: id.clone(),
                    wave_id: wave.into(),
                    serial_no: *s,
                    created_at: *s * 1000,
                    updated_at: None,
                    author: Some("probe".into()),
                    content: format!("message {s}"),
                    media: vec![],
                    is_signed: false,
                    client_drop_id: None,
                    json: format!("{{\"id\":\"{id}\"}}"),
                });
                out.push(*s);
            }
            out
        }

        fn of(&self, wave: &str) -> Vec<DropRecord> {
            let mut v: Vec<_> = self
                .drops
                .lock()
                .unwrap()
                .iter()
                .filter(|d| d.wave_id == wave)
                .cloned()
                .collect();
            v.sort_by_key(|d| d.serial_no);
            v
        }
    }

    impl Api for FakeApi {
        fn posting_account(&self) -> Option<String> {
            self.account.lock().unwrap().clone()
        }

        fn wave_drops(&self, wave_id: &str, page: Page) -> Result<Vec<DropRecord>, ApiError> {
            *self.calls.lock().unwrap() += 1;
            if matches!(page, Page::Older { .. })
                && std::mem::take(&mut *self.fail_refresh.lock().unwrap())
            {
                return Err(ApiError::Network("offline".into()));
            }
            if let Some(e) = self.fail_next_drops.lock().unwrap().take() {
                return Err(e);
            }
            let all = self.of(wave_id);
            Ok(match page {
                Page::Newest { limit } => all.into_iter().rev().take(limit as usize).collect(),
                Page::Older { serial, limit } => all
                    .into_iter()
                    .rev()
                    .filter(|d| d.serial_no < serial)
                    .take(limit as usize)
                    .collect(),
                Page::Newer { serial, limit } => all
                    .into_iter()
                    .filter(|d| d.serial_no > serial)
                    .take(limit as usize)
                    .collect(),
            })
        }

        fn drop_by_id(&self, id: &str) -> Result<DropRecord, ApiError> {
            if let Some(e) = self.fail_next_lookup.lock().unwrap().take() {
                return Err(e);
            }
            self.drops
                .lock()
                .unwrap()
                .iter()
                .find(|d| d.id == id)
                .cloned()
                .ok_or(ApiError::Http {
                    status: 404,
                    body: String::new(),
                })
        }

        fn create_drop(&self, request: &serde_json::Value) -> Result<DropRecord, ApiError> {
            if let Some(e) = self.fail_next_create.lock().unwrap().take() {
                return Err(e);
            }
            if *self.no_client_drop_id.lock().unwrap() && request.get("client_drop_id").is_some() {
                return Err(ApiError::Http {
                    status: 400,
                    body: "{\"error\":\"\\\"client_drop_id\\\" is not allowed\"}".into(),
                });
            }
            self.created.lock().unwrap().push(request.clone());
            let wave = request["wave_id"].as_str().unwrap();
            let s = self.add(wave, 1)[0];
            let mut d = self
                .of(wave)
                .into_iter()
                .find(|d| d.serial_no == s)
                .unwrap();
            d.content = request["parts"][0]["content"].as_str().unwrap_or("").into();
            d.client_drop_id = request["client_drop_id"].as_str().map(str::to_string);
            if let Some(stored) = self.drops.lock().unwrap().iter_mut().find(|x| x.id == d.id) {
                stored.content = d.content.clone();
            }
            Ok(d)
        }

        fn signed_events(&self, _: &str) -> Result<serde_json::Value, ApiError> {
            Ok(serde_json::Value::Null)
        }

        fn session_nonce(&self, _: &str) -> Result<Nonce, ApiError> {
            Err(ApiError::Network("offline".into()))
        }

        fn session_login(&self, _: &str, _: &Nonce, _: &str) -> Result<Session, ApiError> {
            Err(ApiError::Network("offline".into()))
        }
    }

    #[test]
    fn first_sync_then_backfill_then_catch_up() {
        let api = FakeApi::default();
        api.add("w", 1000);
        let mut store = Store::open_in_memory().unwrap();
        let sync = Syncer {
            api: &api,
            page_size: 200,
        };
        let r = sync.catch_up(&mut store, "w").unwrap();
        assert_eq!((r.pages, r.inserted), (1, 200));
        let r = sync.backfill(&mut store, "w", 10).unwrap();
        assert_eq!(r.inserted, 800);
        assert_eq!(store.count("w").unwrap(), 1000);
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        assert_eq!(store.coverage("w").unwrap()[0].0, 0, "the whole history");
        // 450 more arrive while away.
        api.add("w", 450);
        let r = sync.catch_up(&mut store, "w").unwrap();
        assert_eq!((r.pages, r.inserted), (3, 450));
        assert_eq!(store.count("w").unwrap(), 1450);
        assert_eq!(store.coverage("w").unwrap().len(), 1);
        // Nothing new: one short page.
        let r = sync.catch_up(&mut store, "w").unwrap();
        assert_eq!((r.pages, r.inserted), (1, 0));
    }

    #[test]
    fn live_drops_extend_or_reveal_gaps() {
        let api = FakeApi::default();
        api.add("w", 50);
        let mut store = Store::open_in_memory().unwrap();
        let sync = Syncer {
            api: &api,
            page_size: 20,
        };
        sync.catch_up(&mut store, "w").unwrap();
        let top = store.coverage("w").unwrap().last().unwrap().1;

        // A frame whose previous drop is our top: contiguous, no fetch.
        let s = api.add("w", 1)[0];
        let d = api.of("w").into_iter().find(|d| d.serial_no == s).unwrap();
        let calls = *api.calls.lock().unwrap();
        assert_eq!(
            sync.apply_live(&mut store, "w", &d, Some(top)).unwrap(),
            Live::Contiguous
        );
        assert_eq!(*api.calls.lock().unwrap(), calls);
        let top = s;

        // We missed 35 drops (a dropped connection); the next frame says so.
        let missed = api.add("w", 35);
        let s = api.add("w", 1)[0];
        let d = api.of("w").into_iter().find(|d| d.serial_no == s).unwrap();
        let prev = *missed.last().unwrap();
        assert_eq!(
            sync.apply_live(&mut store, "w", &d, Some(prev)).unwrap(),
            Live::Gap { from: top, to: s }
        );
        let r = sync.repair_gaps(&mut store, "w").unwrap();
        assert_eq!(r.gaps_repaired, 1);
        assert!(missed.iter().all(|m| store.holds_serial("w", *m).unwrap()));
        assert_eq!(store.coverage("w").unwrap().len(), 1, "one range again");
    }
}
