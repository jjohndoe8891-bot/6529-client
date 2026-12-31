//! An in-memory relay that behaves as R16 section 11's CRP v1 relay does,
//! for the conformance suite and for tests of everything above the
//! [`Transport`] port. It carries signed events it is given (it never signs)
//! and can be told to lose items, drop its link or fail publishes.
//!
//! Each wave is its own log on the relay, with a receive sequence (`rseq`)
//! that increases by one per item, so a subscription's stream is contiguous
//! and a skipped `rseq` is a gap. (Whether CRP numbers per relay log, as R16
//! section 5 sketches, or per wave, or carries a `prev_rseq` the way legacy
//! frames carry `prev_serial_no`, is for the CRP spec to settle: a filtered
//! subscription cannot see gaps in a per-relay sequence.)

use crate::model::*;
use crate::ports::{SyncIndex, Transport};
use client_events::verify::SignedEvent;
use std::collections::BTreeMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

struct Stored {
    rseq: u64,
    event: SignedEvent,
    receipts: Vec<Receipt>,
}

struct MockSub {
    id: SubId,
    filter: Filter,
    to: Sender<Tagged>,
    /// Last rseq delivered, per lowercase wave.
    last: BTreeMap<String, u64>,
}

#[derive(Default)]
struct RelayState {
    log_epoch: u64,
    logs: BTreeMap<String, Vec<Stored>>,
    subs: Vec<MockSub>,
    next_sub: SubId,
    lose_next: usize,
    fail_publishes: usize,
    fail_history: usize,
    /// A cursor more than this many items behind gets `RESYNC`.
    replay_max: u64,
    publishes: u64,
}

/// A mock CRP relay.
#[derive(Clone)]
pub struct MockRelay {
    id: SourceId,
    state: Arc<Mutex<RelayState>>,
}

impl std::fmt::Debug for MockRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockRelay")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl MockRelay {
    pub fn new(name: &str) -> MockRelay {
        MockRelay {
            id: format!("mock:{name}"),
            state: Arc::new(Mutex::new(RelayState {
                log_epoch: 1,
                next_sub: 1,
                replay_max: 10_000,
                ..RelayState::default()
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, RelayState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Takes an event in (bridge intake or gossip) and pushes it to its
    /// subscribers. Returns `false` for a duplicate.
    pub fn ingest(&self, event: SignedEvent, receipts: Vec<Receipt>) -> bool {
        let mut s = self.lock();
        let wave = event.wave.to_ascii_lowercase();
        let log = s.logs.entry(wave.clone()).or_default();
        if log
            .iter()
            .any(|x| x.event.id.eq_ignore_ascii_case(&event.id))
        {
            return false;
        }
        let rseq = log.last().map_or(1, |x| x.rseq + 1);
        log.push(Stored {
            rseq,
            event,
            receipts,
        });
        let epoch = s.log_epoch;
        let lose = if s.lose_next > 0 {
            s.lose_next -= 1;
            true
        } else {
            false
        };
        if !lose {
            let item = s.logs[&wave]
                .last()
                .map(|x| (x.event.clone(), x.receipts.clone()));
            if let Some((ev, rc)) = item {
                let id = self.id.clone();
                push(&mut s.subs, &id, epoch, &wave, rseq, &ev, &rc);
            }
        }
        true
    }

    /// Loses the next `n` pushes to subscribers (they stay in the log).
    pub fn lose_next(&self, n: usize) {
        self.lock().lose_next = n;
    }

    pub fn fail_next_publishes(&self, n: usize) {
        self.lock().fail_publishes = n;
    }

    /// Fails the next `n` history requests.
    pub fn fail_next_history(&self, n: usize) {
        self.lock().fail_history = n;
    }

    pub fn set_replay_max(&self, n: u64) {
        self.lock().replay_max = n;
    }

    /// The link drops and comes back: every subscription must catch up.
    pub fn break_link(&self) {
        let mut s = self.lock();
        let id = self.id.clone();
        s.subs.retain(|x| {
            x.to.send(Tagged {
                source: id.clone(),
                sub: x.id,
                session: 0,
                signal: Signal::Resync {
                    sub: x.id,
                    reason: ResyncReason::Reconnected,
                },
                received: Instant::now(),
            })
            .is_ok()
        });
    }

    pub fn publishes(&self) -> u64 {
        self.lock().publishes
    }

    pub fn len(&self, wave: &str) -> usize {
        self.lock()
            .logs
            .get(&wave.to_ascii_lowercase())
            .map_or(0, Vec::len)
    }

    pub fn is_empty(&self, wave: &str) -> bool {
        self.len(wave) == 0
    }
}

fn push(
    subs: &mut Vec<MockSub>,
    source: &SourceId,
    epoch: u64,
    wave: &str,
    rseq: u64,
    ev: &SignedEvent,
    receipts: &[Receipt],
) {
    subs.retain_mut(|x| {
        if !x.filter.has_wave(wave) {
            return true;
        }
        let received = Instant::now();
        let last = x.last.get(wave).copied().unwrap_or(rseq - 1);
        if rseq > last + 1 {
            let gap = Signal::Gap {
                wave: ev.wave.clone(),
                hint: GapHint::Rseq {
                    log_epoch: epoch,
                    expected: last + 1,
                    got: rseq,
                },
            };
            if x.to
                .send(Tagged {
                    source: source.clone(),
                    sub: x.id,
                    session: 0,
                    signal: gap,
                    received,
                })
                .is_err()
            {
                return false;
            }
        }
        x.last.insert(wave.to_string(), rseq.max(last));
        let signal = Signal::Event {
            event: Box::new(ev.clone()),
            receipts: receipts.to_vec(),
            cursor: Some(Cursor {
                source: source.clone(),
                wave: ev.wave.clone(),
                at: Position::Rseq {
                    log_epoch: epoch,
                    rseq,
                },
            }),
            prov: Provenance {
                source: source.clone(),
                coverage: None,
            },
        };
        x.to.send(Tagged {
            source: source.clone(),
            sub: x.id,
            session: 0,
            signal,
            received,
        })
        .is_ok()
    });
}

fn envelope(x: &Stored) -> Envelope {
    Envelope::Event {
        event: Box::new(x.event.clone()),
        receipts: x.receipts.clone(),
    }
}

impl Transport for MockRelay {
    fn id(&self) -> SourceId {
        self.id.clone()
    }

    fn caps(&self) -> TransportCaps {
        TransportCaps {
            publish_v1: true,
            publish_v2: false,
            history: true,
            replay: true,
            negentropy: false,
            ephemeral: false,
            private_shards: false,
            activity: false,
            max_live_waves: 0,
        }
    }

    fn status(&self) -> LinkStatus {
        LinkStatus::Open
    }

    fn publish(&self, event: &SignedEvent) -> Result<PublishAck, TransportError> {
        {
            let mut s = self.lock();
            if s.fail_publishes > 0 {
                s.fail_publishes -= 1;
                return Err(TransportError::Network("injected failure".into()));
            }
            s.publishes += 1;
        }
        let receipt = Receipt::HostAck {
            relay_id: self.id.clone(),
            received_at_ms: now_ms(),
            signature: Vec::new(),
        };
        let fresh = self.ingest(event.clone(), vec![receipt.clone()]);
        Ok(PublishAck {
            event_id: event.id.clone(),
            status: if fresh {
                PublishStatus::Accepted
            } else {
                PublishStatus::Duplicate
            },
            receipts: vec![receipt],
        })
    }

    fn subscribe(
        &self,
        filter: Filter,
        since: Option<Cursor>,
        to: Sender<Tagged>,
    ) -> Result<SubId, TransportError> {
        let Filter::Waves(waves) = &filter else {
            return Err(TransportError::Unsupported("mock relay: wave filters only"));
        };
        let mut s = self.lock();
        let id = s.next_sub;
        s.next_sub += 1;
        let epoch = s.log_epoch;
        let mut last = BTreeMap::new();
        for w in waves {
            let w = w.to_ascii_lowercase();
            let head = s.logs.get(&w).and_then(|l| l.last()).map_or(0, |x| x.rseq);
            let from = match &since {
                Some(Cursor {
                    at: Position::Rseq { log_epoch, rseq },
                    wave,
                    ..
                }) if wave.eq_ignore_ascii_case(&w) => {
                    if *log_epoch != epoch || head.saturating_sub(*rseq) > s.replay_max {
                        let _ = to.send(Tagged {
                            source: self.id.clone(),
                            sub: id,
                            session: 0,
                            signal: Signal::Resync {
                                sub: id,
                                reason: ResyncReason::CursorTooOld,
                            },
                            received: Instant::now(),
                        });
                        head
                    } else {
                        *rseq
                    }
                }
                _ => head,
            };
            // Replay what the cursor has not seen.
            for x in s
                .logs
                .get(&w)
                .into_iter()
                .flatten()
                .filter(|x| x.rseq > from)
            {
                let _ = to.send(Tagged {
                    source: self.id.clone(),
                    sub: id,
                    session: 0,
                    signal: Signal::Event {
                        event: Box::new(x.event.clone()),
                        receipts: x.receipts.clone(),
                        cursor: Some(Cursor {
                            source: self.id.clone(),
                            wave: x.event.wave.clone(),
                            at: Position::Rseq {
                                log_epoch: epoch,
                                rseq: x.rseq,
                            },
                        }),
                        prov: Provenance::default(),
                    },
                    received: Instant::now(),
                });
            }
            last.insert(w, head);
        }
        s.subs.push(MockSub {
            id,
            filter,
            to,
            last,
        });
        Ok(id)
    }

    fn unsubscribe(&self, sub: SubId) {
        self.lock().subs.retain(|x| x.id != sub);
    }

    fn history(
        &self,
        wave: &WaveRef,
        page: Keyset,
        limit: u16,
    ) -> Result<Page<Envelope>, TransportError> {
        let mut s = self.lock();
        if s.fail_history > 0 {
            s.fail_history -= 1;
            return Err(TransportError::Network("injected failure".into()));
        }
        let log: &[Stored] = s
            .logs
            .get(&wave.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice);
        let limit = usize::from(limit.max(1));
        let (items, next): (Vec<&Stored>, _) = match page {
            Keyset::Latest => {
                let start = log.len().saturating_sub(limit);
                (log[start..].iter().collect(), None)
            }
            Keyset::After(Position::Rseq { rseq, .. }) => {
                let items: Vec<&Stored> =
                    log.iter().filter(|x| x.rseq > rseq).take(limit).collect();
                let next = (items.len() == limit).then(|| {
                    Keyset::After(Position::Rseq {
                        log_epoch: s.log_epoch,
                        rseq: items.last().map_or(rseq, |x| x.rseq),
                    })
                });
                (items, next)
            }
            _ => return Err(TransportError::Unsupported("mock relay: rseq pages")),
        };
        Ok(Page {
            items: items.into_iter().map(envelope).collect(),
            next,
            prov: Provenance {
                source: self.id.clone(),
                coverage: None,
            },
        })
    }

    fn fetch(&self, ids: &[ItemRef]) -> Result<Vec<Envelope>, TransportError> {
        let s = self.lock();
        Ok(s.logs
            .values()
            .flatten()
            .filter(|x| {
                ids.iter().any(|i| match i {
                    ItemRef::Event(id) => {
                        client_codec::hex::encode_0x(id).eq_ignore_ascii_case(&x.event.id)
                    }
                    ItemRef::LegacyDrop(_) => false,
                })
            })
            .map(envelope)
            .collect())
    }

    fn fetch_body(&self, body_hash: &[u8; 32]) -> Result<String, TransportError> {
        let want = client_codec::hex::encode_0x(body_hash);
        let s = self.lock();
        s.logs
            .values()
            .flatten()
            .find(|x| x.event.body_hash.eq_ignore_ascii_case(&want))
            .and_then(|x| x.event.body.clone())
            .ok_or(TransportError::Network("no such body".into()))
    }

    /// A naive set difference over the window; a real relay runs Negentropy.
    fn reconcile(
        &self,
        wave: &WaveRef,
        w: TimeWindow,
        local: &dyn SyncIndex,
    ) -> Result<SyncReport, TransportError> {
        let have: std::collections::BTreeSet<_> = local
            .events_in(wave, w)
            .into_iter()
            .map(|(_, id)| id)
            .collect();
        let s = self.lock();
        let log: &[Stored] = s
            .logs
            .get(&wave.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice);
        let mut report = SyncReport {
            rounds: 1,
            ..SyncReport::default()
        };
        let mine: std::collections::BTreeSet<_> = log
            .iter()
            .filter(|x| x.event.claimed_time >= w.from_ms && x.event.claimed_time <= w.to_ms)
            .filter_map(|x| client_codec::hex::decode_fixed::<32>(&x.event.id))
            .collect();
        for x in log {
            if let Some(id) = client_codec::hex::decode_fixed::<32>(&x.event.id)
                && mine.contains(&id)
                && !have.contains(&id)
            {
                report.fetched.push(envelope(x));
            }
        }
        report.missing_there = have
            .difference(&mine)
            .map(|id| ItemRef::Event(*id))
            .collect();
        Ok(report)
    }

    fn send_ephemeral(&self, _: &WaveRef, _: EphemeralKind) -> Result<(), TransportError> {
        Err(TransportError::Unsupported("mock relay: ephemeral"))
    }
}
