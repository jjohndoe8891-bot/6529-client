//! The `DeliveryManager` (R16 section 12): above every transport, below the
//! store. It holds N transports and:
//!
//! - **dedupes** by event id, by legacy drop version, and across the two
//!   through aliases (a `BridgeAccept` receipt names the drop an event
//!   became);
//! - **verifies** pushed events with `client-events` before storing them;
//! - **tracks coverage**: how many sources delivered each item (k of n);
//! - **keeps cursors** per (source, wave), and resumes from them;
//! - **repairs gaps**: a `Gap` signal, a `Resync` or a resume without replay
//!   becomes history pages until the store holds what was missed; a request
//!   that fails is repeated from the same place, with a growing delay;
//! - **keeps the outbox**: a signed event is retried until a source accepts
//!   it, with the core's retry policy (1 s doubling to 30 s, 5 attempts),
//!   and a v1 event older than 10 minutes is handed back for re-signing,
//!   because 6529.io rejects it.
//!
//! It writes only into an [`EventSink`] (the store).

use crate::model::*;
use crate::ports::{EventSink, RightsSource, Transport};
use client_core::store::{StoreError, stale_revision};
use client_events::verify::{Limits, SignedEvent, check_event};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// What happened to one signal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// First copy of an item: stored.
    New {
        key: DedupeKey,
        source: SourceId,
        /// When the transport read it.
        received: Instant,
    },
    /// Another copy of an item already held (coverage grows).
    Duplicate {
        key: DedupeKey,
        source: SourceId,
    },
    /// Same item, changed server-side fields (for example ratings): stored.
    Updated {
        key: DedupeKey,
        source: SourceId,
    },
    /// An item fetched to close a gap or catch up.
    Repaired {
        key: DedupeKey,
        source: SourceId,
    },
    /// A pushed event that does not verify: not stored.
    Rejected {
        source: SourceId,
        reason: String,
    },
    Removed {
        wave: WaveRef,
        target: ItemRef,
    },
    /// The store could not save an item or a deletion. It is kept in memory
    /// and written again; `New`, `Updated`, `Repaired` or `Removed` follows
    /// once that works. Reported on the first failure only. An older revision
    /// of a drop is not kept beside a newer one.
    Unsaved {
        source: SourceId,
        error: String,
    },
    /// A gap was signalled; `fetched` items closed it (0: it was not real).
    /// Not reported when a request failed: a later `Resynced` follows.
    GapRepaired {
        wave: WaveRef,
        fetched: usize,
    },
    /// A catch-up completed, at once or after failed attempts.
    Resynced {
        source: SourceId,
        fetched: usize,
    },
    /// Anything the store does not keep (activity, typing, read state...).
    Passed(Signal),
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ManagerStats {
    pub signals: u64,
    pub new: u64,
    pub duplicates: u64,
    pub updated: u64,
    pub repaired: u64,
    pub rejected: u64,
    pub gaps: u64,
    pub false_gaps: u64,
    pub resyncs: u64,
    pub published: u64,
    pub publish_retries: u64,
    /// Waves moved onto a standby source because a home went down.
    pub failovers: u64,
}

/// An outbox entry's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboxState {
    Pending {
        attempts: u32,
        next_at_ms: u64,
    },
    /// Accepted (or a duplicate of an accepted one) by `source`.
    Sent {
        source: SourceId,
        ack: PublishAck,
    },
    /// Refused by a source; not retried.
    Failed(String),
    /// Retries exhausted; waits for a manual retry.
    Stalled {
        attempts: u32,
        last_error: String,
    },
    /// Too old for 6529.io to accept: sign it again with a fresh time.
    NeedsResign,
}

#[derive(Clone, Debug)]
struct OutboxEntry {
    account: Option<String>,
    event: SignedEvent,
    state: OutboxState,
}

/// The retry policy, as the core's action lifecycle.
const RETRY_BASE_MS: u64 = 1_000;
const RETRY_MAX_MS: u64 = 30_000;
const RETRY_ATTEMPTS: u32 = 5;
/// 6529.io rejects v1 claimed times more than 10 minutes off its clock.
const V1_MAX_AGE_MS: u64 = 10 * 60 * 1000;

#[derive(Default)]
struct Seen {
    sources: BTreeSet<SourceId>,
    fingerprint: u64,
}

fn fingerprint(e: &Envelope) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match e {
        Envelope::Legacy(d) => d.json.hash(&mut h),
        Envelope::Event { event, .. } => event.id.hash(&mut h),
    }
    h.finish()
}

/// History that could not be fetched yet: live items may already have moved
/// the cursor and the store's top past it.
struct Owed {
    /// The request that failed.
    page: Keyset,
    attempts: u32,
    next_at: Instant,
}

/// The page that starts earlier; `a` when the two cannot be compared.
fn earlier(a: Keyset, b: Keyset) -> Keyset {
    match (&a, &b) {
        (Keyset::After(Position::Serial(x)), Keyset::After(Position::Serial(y))) if y < x => b,
        (
            Keyset::After(Position::Rseq {
                log_epoch: e,
                rseq: x,
            }),
            Keyset::After(Position::Rseq {
                log_epoch: f,
                rseq: y,
            }),
        ) if e == f && y < x => b,
        _ => a,
    }
}

/// A write the store refused, kept for another try.
enum Unsaved {
    Item {
        item: Envelope,
        source: SourceId,
        received: Option<Instant>,
    },
    Removal {
        wave: WaveRef,
        target: ItemRef,
        source: SourceId,
    },
}

/// Whether `new` makes a waiting write of `kept` pointless: the same item,
/// and for a drop a revision that is not older by the store's rule.
fn supersedes(new: &Envelope, kept: &Envelope) -> bool {
    match (new, kept) {
        (Envelope::Legacy(n), Envelope::Legacy(k)) => {
            n.id.eq_ignore_ascii_case(&k.id) && !stale_revision(n.updated_at, k.updated_at)
        }
        _ => new.key() == kept.key(),
    }
}

/// Delivery above N transports.
pub struct DeliveryManager<S: EventSink> {
    sources: Vec<Arc<dyn Transport>>,
    rights: Option<Arc<dyn RightsSource>>,
    pub sink: S,
    tx: Sender<Tagged>,
    rx: Receiver<Tagged>,
    /// (source index, sub id) -> wave of a live subscription.
    subs: HashMap<(usize, SubId), WaveRef>,
    /// Waves followed, lowercase.
    followed: BTreeSet<String>,
    seen: HashMap<DedupeKey, Seen>,
    /// Lowercase legacy drop id -> the event id it was published as.
    aliases: HashMap<String, client_events::EventId>,
    cursors: BTreeMap<(SourceId, WaveRef), Cursor>,
    /// (source, lowercase wave) -> history still to be fetched.
    owed: BTreeMap<(SourceId, WaveRef), Owed>,
    outbox: Vec<OutboxEntry>,
    /// Failed writes, oldest first.
    unsaved: Vec<Unsaved>,
    unsaved_attempts: u32,
    unsaved_next_at: Instant,
    limits: Limits,
    pub stats: ManagerStats,
}

impl<S: EventSink> std::fmt::Debug for DeliveryManager<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryManager")
            .field(
                "sources",
                &self.sources.iter().map(|s| s.id()).collect::<Vec<_>>(),
            )
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<S: EventSink> DeliveryManager<S> {
    /// `sources` in preference order: the first two that can carry a wave
    /// are its homes. `rights` supplies grants for verifying pushed events.
    ///
    /// # Panics
    /// If two sources share an id: dedupe and coverage count by source.
    pub fn new(
        sources: Vec<Arc<dyn Transport>>,
        rights: Option<Arc<dyn RightsSource>>,
        sink: S,
    ) -> Self {
        let ids: BTreeSet<SourceId> = sources.iter().map(|s| s.id()).collect();
        assert_eq!(ids.len(), sources.len(), "every source needs its own id");
        let (tx, rx) = mpsc::channel();
        DeliveryManager {
            sources,
            rights,
            sink,
            tx,
            rx,
            subs: HashMap::new(),
            followed: BTreeSet::new(),
            seen: HashMap::new(),
            aliases: HashMap::new(),
            cursors: BTreeMap::new(),
            owed: BTreeMap::new(),
            outbox: Vec::new(),
            unsaved: Vec::new(),
            unsaved_attempts: 0,
            unsaved_next_at: Instant::now(),
            limits: Limits::default(),
            stats: ManagerStats::default(),
        }
    }

    fn index(&self, source: &str) -> Option<usize> {
        self.sources.iter().position(|s| s.id() == source)
    }

    /// The saved cursor for a source and wave.
    pub fn cursor(&self, source: &str, wave: &str) -> Option<&Cursor> {
        self.cursors
            .get(&(source.to_string(), wave.to_ascii_lowercase()))
    }

    /// Restores a cursor saved by an earlier run.
    pub fn restore_cursor(&mut self, c: Cursor) {
        self.cursors
            .insert((c.source.clone(), c.wave.to_ascii_lowercase()), c);
    }

    /// How many sources delivered an item, of the sources carrying it.
    pub fn coverage(&self, key: &DedupeKey) -> (usize, usize) {
        let k = self.seen.get(key).map_or(0, |s| s.sources.len());
        (k, self.homes().len().max(k))
    }

    fn open(&self, i: usize) -> bool {
        self.sources[i].status() == LinkStatus::Open
    }

    /// The two most preferred sources whose links are open; while fewer than
    /// two are open, the most preferred others make up the number.
    fn homes(&self) -> Vec<usize> {
        let mut v: Vec<usize> = (0..self.sources.len())
            .filter(|&i| self.open(i))
            .take(2)
            .collect();
        for i in 0..self.sources.len() {
            if v.len() >= 2 {
                break;
            }
            if !v.contains(&i) {
                v.push(i);
            }
        }
        v
    }

    /// Opens a wave on its home sources, resuming from saved cursors. A
    /// source that cannot replay is caught up through its history. Later,
    /// [`DeliveryManager::poll`] keeps two open sources on it, failing over
    /// when one goes down.
    pub fn follow(&mut self, wave: &str) -> Result<Vec<Delivery>, TransportError> {
        self.followed.insert(wave.to_ascii_lowercase());
        let mut out = Vec::new();
        let mut opened = 0;
        for i in self.homes() {
            out.extend(self.open_on(i, wave)?.unwrap_or_default());
            if self.carries(i, wave) {
                opened += 1;
            }
        }
        if opened == 0 {
            return Err(TransportError::Unsupported("no source can carry this wave"));
        }
        Ok(out)
    }

    fn carries(&self, i: usize, wave: &str) -> bool {
        self.subs
            .iter()
            .any(|((j, _), w)| *j == i && w.eq_ignore_ascii_case(wave))
    }

    /// Subscribes one source to a wave; `None` when it cannot carry it.
    fn open_on(&mut self, i: usize, wave: &str) -> Result<Option<Vec<Delivery>>, TransportError> {
        let mut out = Vec::new();
        {
            let src = self.sources[i].clone();
            let since = self
                .cursor(&src.id(), wave)
                .cloned()
                .or_else(|| {
                    self.sink.legacy_top(&wave.to_string()).map(|s| Cursor {
                        source: src.id(),
                        wave: wave.to_string(),
                        at: Position::Serial(s),
                    })
                })
                // A serial is a place in the service's log. A replaying source
                // cannot resume there, so it is caught up like a first open.
                .filter(|c| src.caps().replay != matches!(c.at, Position::Serial(_)));
            match src.subscribe(Filter::wave(wave), since.clone(), self.tx.clone()) {
                Ok(sub) => {
                    self.subs.insert((i, sub), wave.to_string());
                    // A replaying source resumes from the cursor by itself.
                    // Otherwise catch up: from the store's position, or with
                    // the newest page on a first open (R16 section 8, cold
                    // open), so items written before the subscription are
                    // not missed.
                    if since.is_none() || !src.caps().replay {
                        let (got, failed) = self.catch_up(i, wave);
                        if let Some(e) = failed {
                            return Err(e);
                        }
                        out.extend(got);
                    }
                }
                Err(TransportError::Unsupported(_)) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
        Ok(Some(out))
    }

    /// Failover: every followed wave keeps two open sources when it can. A
    /// source that failed for good is dropped; while fewer than two carrying
    /// sources are open, the next open source takes the wave on, catching up
    /// from the store. A source that is only reconnecting stays subscribed.
    fn maintain(&mut self) -> Vec<Delivery> {
        let mut out = Vec::new();
        let dead: Vec<(usize, SubId)> = self
            .subs
            .keys()
            .filter(|(i, _)| {
                matches!(
                    self.sources[*i].status(),
                    LinkStatus::Failed(_) | LinkStatus::Closed
                )
            })
            .copied()
            .collect();
        for k in dead {
            self.sources[k.0].unsubscribe(k.1);
            self.subs.remove(&k);
        }
        let waves: Vec<String> = self.followed.iter().cloned().collect();
        for wave in waves {
            let open_carriers = (0..self.sources.len())
                .filter(|&i| self.carries(i, &wave) && self.open(i))
                .count();
            if open_carriers >= 2 {
                continue;
            }
            let standby: Vec<usize> = (0..self.sources.len())
                .filter(|&i| self.open(i) && !self.carries(i, &wave))
                .take(2 - open_carriers)
                .collect();
            for i in standby {
                if let Ok(Some(d)) = self.open_on(i, &wave) {
                    self.stats.failovers += 1;
                    out.extend(d);
                    // A standby has no cursor of its own: fill in from the store.
                    if self.sources[i].caps().history {
                        out.extend(self.catch_up(i, &wave).0);
                    }
                }
            }
        }
        out.extend(self.fetch_owed());
        out
    }

    /// Repeats the failed history requests that are due.
    fn fetch_owed(&mut self) -> Vec<Delivery> {
        let now = Instant::now();
        let due: Vec<(SourceId, WaveRef)> = self
            .owed
            .iter()
            .filter(|(_, o)| o.next_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::new();
        for (source, wave) in due {
            let Some(i) = self.index(&source) else {
                continue;
            };
            if self.open(i) && self.carries(i, &wave) {
                out.extend(self.resync(i, &wave));
            }
        }
        out
    }

    /// Catches up, and reports `Resynced` once nothing is owed.
    fn resync(&mut self, i: usize, wave: &str) -> Vec<Delivery> {
        let (mut out, failed) = self.catch_up(i, wave);
        if failed.is_none() {
            out.push(Delivery::Resynced {
                source: self.sources[i].id(),
                fetched: out.len(),
            });
        }
        out
    }

    /// Closes a wave on every source.
    pub fn unfollow(&mut self, wave: &str) {
        self.followed.remove(&wave.to_ascii_lowercase());
        let gone: Vec<(usize, SubId)> = self
            .subs
            .iter()
            .filter(|(_, w)| w.eq_ignore_ascii_case(wave))
            .map(|(k, _)| *k)
            .collect();
        for (i, sub) in gone {
            self.sources[i].unsubscribe(sub);
            self.subs.remove(&(i, sub));
        }
    }

    /// Handles signals for up to `timeout`, returning what each did. Returns
    /// after the first batch of signals arrives, or at the timeout.
    pub fn poll(&mut self, timeout: Duration) -> Vec<Delivery> {
        let mut out = self.save_again();
        out.extend(self.maintain());
        let first = match self.rx.recv_timeout(timeout) {
            Ok(t) => t,
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return out,
        };
        out.extend(self.handle(first));
        while let Ok(t) = self.rx.try_recv() {
            out.extend(self.handle(t));
        }
        out
    }

    /// Keeps a failed write and reports it.
    fn keep(&mut self, w: Unsaved, e: &StoreError) -> Delivery {
        if self.unsaved.is_empty() {
            self.unsaved_attempts = 0;
            self.unsaved_next_at = Instant::now() + Duration::from_millis(RETRY_BASE_MS);
        }
        let (Unsaved::Item { source, .. } | Unsaved::Removal { source, .. }) = &w;
        let source = source.clone();
        // One entry per item: the latest copy replaces an earlier one, but
        // an older revision of a drop gives way to a newer one.
        let mut newer_waits = false;
        if let Unsaved::Item { item: new, .. } = &w {
            self.unsaved
                .retain(|u| !matches!(u, Unsaved::Item { item, .. } if supersedes(new, item)));
            newer_waits = self
                .unsaved
                .iter()
                .any(|u| matches!(u, Unsaved::Item { item, .. } if supersedes(item, new)));
        }
        if !newer_waits {
            self.unsaved.push(w);
        }
        Delivery::Unsaved {
            source,
            error: e.to_string(),
        }
    }

    /// Writes the kept items again when they are due.
    fn save_again(&mut self) -> Vec<Delivery> {
        if self.unsaved.is_empty() || Instant::now() < self.unsaved_next_at {
            return Vec::new();
        }
        let attempts = self.unsaved_attempts + 1;
        let mut out = Vec::new();
        for w in std::mem::take(&mut self.unsaved) {
            out.extend(match w {
                Unsaved::Item {
                    item,
                    source,
                    received,
                } => self.store(item, &source, received),
                Unsaved::Removal {
                    wave,
                    target,
                    source,
                } => Some(self.remove(wave, target, source)),
            });
        }
        out.retain(|d| !matches!(d, Delivery::Unsaved { .. }));
        self.unsaved_attempts = attempts;
        let delay = (RETRY_BASE_MS << attempts.min(16)).min(RETRY_MAX_MS);
        self.unsaved_next_at = Instant::now() + Duration::from_millis(delay);
        out
    }

    fn remove(&mut self, wave: WaveRef, target: ItemRef, source: SourceId) -> Delivery {
        // A repeated deletion replaces any pending attempt. A successful
        // retry must only produce one removal.
        self.unsaved.retain(|u| {
            !matches!(u, Unsaved::Removal { wave: w, target: t, .. }
                if w.eq_ignore_ascii_case(&wave) && t == &target)
        });
        // A deleted drop must not be written by a later try.
        if let ItemRef::LegacyDrop(id) = &target {
            self.unsaved.retain(|u| {
                !matches!(u, Unsaved::Item { item: Envelope::Legacy(d), .. }
                    if d.id.eq_ignore_ascii_case(id))
            });
        }
        match self.sink.remove(&wave, &target) {
            Ok(()) => Delivery::Removed { wave, target },
            Err(e) => self.keep(
                Unsaved::Removal {
                    wave,
                    target,
                    source,
                },
                &e,
            ),
        }
    }

    fn store(
        &mut self,
        e: Envelope,
        source: &SourceId,
        received: Option<Instant>,
    ) -> Option<Delivery> {
        // Live, replayed, repaired or caught up: every event is checked
        // before the store sees it. Sources are untrusted (R16 section 6).
        if let Envelope::Event { event, receipts } = &e {
            if let Err(reason) = self.verify(event) {
                self.stats.rejected += 1;
                return Some(Delivery::Rejected {
                    source: source.clone(),
                    reason,
                });
            }
            let receipts = receipts.clone();
            self.alias(&event.id, &receipts);
        }
        let key = e.key()?;
        let mut keys = vec![key.clone()];
        if let Envelope::Legacy(d) = &e
            && let Some(id) = self.aliases.get(&d.id.to_ascii_lowercase())
        {
            keys.push(DedupeKey::Event(*id));
        }
        let fp = fingerprint(&e);
        let known = keys.iter().find(|k| self.seen.contains_key(k)).cloned();
        if let Envelope::Legacy(d) = &e {
            let c = Cursor {
                source: source.clone(),
                wave: d.wave_id.clone(),
                at: Position::Serial(d.serial_no),
            };
            let slot = (source.clone(), d.wave_id.to_ascii_lowercase());
            match self.cursors.get(&slot) {
                Some(Cursor {
                    at: Position::Serial(s),
                    ..
                }) if *s >= d.serial_no => {}
                _ => {
                    self.cursors.insert(slot, c);
                }
            }
        }
        let changed = known.as_ref().is_none_or(|k| {
            matches!(e, Envelope::Legacy(_))
                && self.seen.get(k).is_some_and(|s| s.fingerprint != fp)
        });
        if changed {
            // An item counts as seen only once it is saved.
            if let Err(err) = self.sink.put(&e) {
                let w = Unsaved::Item {
                    item: e,
                    source: source.clone(),
                    received,
                };
                return Some(self.keep(w, &err));
            }
        }
        // The latest observation supersedes any failed write of this item,
        // even when the stored copy already matches it. A newer revision of
        // the drop keeps waiting.
        self.unsaved
            .retain(|u| !matches!(u, Unsaved::Item { item, .. } if supersedes(&e, item)));
        match known {
            Some(k) => {
                let seen = self.seen.entry(k.clone()).or_default();
                seen.sources.insert(source.clone());
                if changed {
                    seen.fingerprint = fp;
                    self.stats.updated += 1;
                    Some(Delivery::Updated {
                        key: k,
                        source: source.clone(),
                    })
                } else {
                    self.stats.duplicates += 1;
                    Some(Delivery::Duplicate {
                        key: k,
                        source: source.clone(),
                    })
                }
            }
            None => {
                for k in &keys {
                    let s = self.seen.entry(k.clone()).or_default();
                    s.sources.insert(source.clone());
                    s.fingerprint = fp;
                }
                match received {
                    Some(received) => {
                        self.stats.new += 1;
                        Some(Delivery::New {
                            key,
                            source: source.clone(),
                            received,
                        })
                    }
                    None => {
                        self.stats.repaired += 1;
                        Some(Delivery::Repaired {
                            key,
                            source: source.clone(),
                        })
                    }
                }
            }
        }
    }

    fn verify(&self, e: &SignedEvent) -> Result<(), String> {
        let Some(rights) = &self.rights else {
            return Err("no rights source to check grants".into());
        };
        let grants: Vec<_> = rights.grant(&e.auth_ref).into_iter().collect();
        check_event(e, &grants, &self.limits).map_err(|r| r.to_string())?;
        if rights.revocation(&e.auth_ref).is_some_and(|r| r.revokes(e)) {
            return Err("grant revoked (after the revocation's cutoff)".into());
        }
        Ok(())
    }

    fn handle(&mut self, t: Tagged) -> Vec<Delivery> {
        self.stats.signals += 1;
        let Some(i) = self.index(&t.source) else {
            return Vec::new();
        };
        if t.session != self.sources[i].session() {
            // Read for a previous account. The new connection's `Resync`
            // catches up.
            return Vec::new();
        }
        match t.signal {
            Signal::LegacyDrop { drop, .. } => self
                .store(Envelope::Legacy(drop), &t.source, Some(t.received))
                .into_iter()
                .collect(),
            Signal::Event {
                event,
                receipts,
                cursor,
                ..
            } => {
                let d = self.store(
                    Envelope::Event { event, receipts },
                    &t.source,
                    Some(t.received),
                );
                if let (Some(c), false) = (cursor, matches!(d, Some(Delivery::Rejected { .. }))) {
                    self.cursors
                        .insert((c.source.clone(), c.wave.to_ascii_lowercase()), c);
                }
                d.into_iter().collect()
            }
            Signal::Gap { wave, hint } => self.repair(i, &wave, &hint),
            Signal::Resync { sub, .. } => {
                self.stats.resyncs += 1;
                let Some(wave) = self.subs.get(&(i, sub)).cloned() else {
                    return Vec::new();
                };
                self.resync(i, &wave)
            }
            Signal::Deleted { wave, target } => {
                vec![self.remove(wave, target, t.source)]
            }
            other => vec![Delivery::Passed(other)],
        }
    }

    fn alias(&mut self, event_id: &str, receipts: &[Receipt]) {
        let Some(id) = client_codec::hex::decode_fixed::<32>(event_id) else {
            return;
        };
        for r in receipts {
            if let Receipt::BridgeAccept { legacy_drop_id, .. } = r {
                self.aliases.insert(legacy_drop_id.to_ascii_lowercase(), id);
            }
        }
    }

    /// Where the store's knowledge of a wave ends on one source.
    fn resume_point(&self, i: usize, wave: &str) -> Option<Position> {
        let src = self.sources[i].id();
        let saved = self.cursor(&src, wave).map(|c| c.at.clone());
        let top = self
            .sink
            .legacy_top(&wave.to_string())
            .map(Position::Serial);
        match (saved, top) {
            (Some(Position::Serial(a)), Some(Position::Serial(b))) => {
                Some(Position::Serial(a.max(b)))
            }
            (Some(p), _) => Some(p),
            (None, t) => t,
        }
    }

    /// Fetches everything after the resume point, or from the request that
    /// failed before. What was stored is returned even when a page fails.
    fn catch_up(&mut self, i: usize, wave: &str) -> (Vec<Delivery>, Option<TransportError>) {
        let slot = (self.sources[i].id(), wave.to_ascii_lowercase());
        let page = match (self.owed.get(&slot), self.resume_point(i, wave)) {
            (Some(o), _) => o.page.clone(),
            (None, Some(p)) => Keyset::After(p),
            (None, None) => Keyset::Latest,
        };
        let (out, failed) = self.pull(i, wave, page, None);
        match failed {
            Some((page, e)) => {
                // This run began at the owed page, so the new one replaces it.
                let attempts = self.owed.remove(&slot).map_or(0, |o| o.attempts);
                self.owe(slot, page, attempts, &e);
                (out, Some(e))
            }
            None => {
                self.owed.remove(&slot);
                (out, None)
            }
        }
    }

    /// Records a failed request, unless the source has no such history.
    fn owe(&mut self, slot: (SourceId, WaveRef), page: Keyset, attempts: u32, e: &TransportError) {
        if matches!(e, TransportError::Unsupported(_)) {
            return;
        }
        let delay = (RETRY_BASE_MS << attempts.min(16)).min(RETRY_MAX_MS);
        let page = match self.owed.remove(&slot) {
            Some(o) => earlier(o.page, page),
            None => page,
        };
        self.owed.insert(
            slot,
            Owed {
                page,
                attempts: attempts + 1,
                next_at: Instant::now() + Duration::from_millis(delay),
            },
        );
    }

    /// Stores history page by page, up to the end or until the store holds
    /// `until`. A failure comes back with the request that failed.
    fn pull(
        &mut self,
        i: usize,
        wave: &str,
        mut page: Keyset,
        until: Option<i64>,
    ) -> (Vec<Delivery>, Option<(Keyset, TransportError)>) {
        let src = self.sources[i].clone();
        let mut out = Vec::new();
        for _ in 0..1000 {
            let p = match src.history(&wave.to_string(), page.clone(), 200) {
                Ok(p) => p,
                // The store's position is in another source's terms (a legacy
                // serial on a relay, say): start from this source's newest.
                Err(TransportError::Unsupported(_)) if page != Keyset::Latest => {
                    page = Keyset::Latest;
                    continue;
                }
                Err(e) => return (out, Some((page, e))),
            };
            for item in p.items {
                out.extend(self.store(item, &src.id(), None));
            }
            let done = until.is_some_and(|s| self.sink.holds_legacy_serial(&wave.to_string(), s));
            match p.next {
                Some(n @ Keyset::After(_)) if !done => page = n,
                _ => break,
            }
        }
        (out, None)
    }

    fn repair(&mut self, i: usize, wave: &str, hint: &GapHint) -> Vec<Delivery> {
        self.stats.gaps += 1;
        let (from, must_hold) = match hint {
            GapHint::PrevSerial { have, prev, .. } => {
                if self.sink.holds_legacy_serial(&wave.to_string(), *prev) {
                    self.stats.false_gaps += 1;
                    return vec![Delivery::GapRepaired {
                        wave: wave.to_string(),
                        fetched: 0,
                    }];
                }
                (Position::Serial(*have), Some(*prev))
            }
            GapHint::Rseq {
                log_epoch,
                expected,
                ..
            } => (
                Position::Rseq {
                    log_epoch: *log_epoch,
                    rseq: expected.saturating_sub(1),
                },
                None,
            ),
        };
        let (mut out, failed) = self.pull(i, wave, Keyset::After(from), must_hold);
        if let Some((page, e)) = failed {
            let slot = (self.sources[i].id(), wave.to_ascii_lowercase());
            let attempts = self.owed.get(&slot).map_or(0, |o| o.attempts);
            self.owe(slot, page, attempts, &e);
            return out;
        }
        let fetched = out
            .iter()
            .filter(|d| matches!(d, Delivery::Repaired { .. }))
            .count();
        out.push(Delivery::GapRepaired {
            wave: wave.to_string(),
            fetched,
        });
        out
    }

    /// Queues a signed event for publishing; returns its outbox index.
    pub fn publish(&mut self, event: SignedEvent, now_ms: u64) -> usize {
        let mut accounts = self
            .sources
            .iter()
            .filter(|s| s.caps().publish_v1)
            .filter_map(|s| s.posting_account());
        let account = accounts.next();
        let state = if accounts.any(|a| Some(&a) != account.as_ref()) {
            OutboxState::Failed("publishing sources use different accounts".into())
        } else {
            OutboxState::Pending {
                attempts: 0,
                next_at_ms: now_ms,
            }
        };
        self.outbox.push(OutboxEntry {
            account,
            event,
            state,
        });
        self.outbox.len() - 1
    }

    pub fn outbox_state(&self, index: usize) -> Option<&OutboxState> {
        self.outbox.get(index).map(|e| &e.state)
    }

    /// Lets a stalled entry try again now.
    pub fn retry(&mut self, index: usize, now_ms: u64) {
        if let Some(e) = self.outbox.get_mut(index)
            && matches!(e.state, OutboxState::Stalled { .. })
        {
            e.state = OutboxState::Pending {
                attempts: 0,
                next_at_ms: now_ms,
            };
        }
    }

    /// Sends every due outbox entry through the home sources in order.
    /// Returns the indexes whose state changed to a final one.
    pub fn pump_outbox(&mut self, now_ms: u64) -> Vec<usize> {
        let mut settled = Vec::new();
        let homes = self.homes();
        for idx in 0..self.outbox.len() {
            let OutboxState::Pending {
                attempts,
                next_at_ms,
            } = self.outbox[idx].state
            else {
                continue;
            };
            if next_at_ms > now_ms {
                continue;
            }
            let event = self.outbox[idx].event.clone();
            if event.anchor == 0 && now_ms.saturating_sub(event.claimed_time) > V1_MAX_AGE_MS {
                self.outbox[idx].state = OutboxState::NeedsResign;
                settled.push(idx);
                continue;
            }
            let mut last_error = None;
            let mut waiting_for_account = false;
            let mut done = None;
            for &i in &homes {
                let src = self.sources[i].clone();
                if !src.caps().publish_v1 {
                    continue;
                }
                let account = self.outbox[idx].account.as_deref();
                match src.publish_for(account, &event) {
                    Ok(ack) => match &ack.status {
                        PublishStatus::Accepted | PublishStatus::Duplicate => {
                            self.alias(&event.id, &ack.receipts);
                            done = Some(OutboxState::Sent {
                                source: src.id(),
                                ack,
                            });
                            break;
                        }
                        PublishStatus::Rejected(r) => {
                            done = Some(OutboxState::Failed(r.clone()));
                            break;
                        }
                        PublishStatus::Deferred | PublishStatus::Held => {
                            last_error = Some(format!("{:?}", ack.status));
                        }
                    },
                    Err(TransportError::AccountChanged) => waiting_for_account = true,
                    Err(e) => last_error = Some(e.to_string()),
                }
            }
            let state = match done {
                Some(s) => {
                    self.stats.published += 1;
                    s
                }
                // Waiting for a sign-in costs no attempt. A real failure on
                // another home still counts and backs off normally.
                None if waiting_for_account && last_error.is_none() => continue,
                None if attempts + 1 >= RETRY_ATTEMPTS => OutboxState::Stalled {
                    attempts: attempts + 1,
                    last_error: last_error.unwrap_or_default(),
                },
                None => {
                    self.stats.publish_retries += 1;
                    let delay = (RETRY_BASE_MS << attempts.min(16)).min(RETRY_MAX_MS);
                    OutboxState::Pending {
                        attempts: attempts + 1,
                        next_at_ms: now_ms + delay,
                    }
                }
            };
            let final_state = !matches!(state, OutboxState::Pending { .. });
            self.outbox[idx].state = state;
            if final_state {
                settled.push(idx);
            }
        }
        settled
    }
}
