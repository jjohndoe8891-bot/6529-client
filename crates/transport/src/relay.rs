//! The relay adapter: CRP v1 over a WebSocket to one relay (R16 sections 11
//! and 12), behind the same [`Transport`] port as the `LegacyAdapter`.
//!
//! - **Connect**: `HELLO` with the protocol version and the network tag; the
//!   relay answers `WELCOME` with its id and log epoch.
//! - **Live**: `SUB` per filter. Each `EV` becomes `Signal::Event` with a
//!   `(log epoch, rseq)` cursor; its grant proof goes into the shared
//!   [`GrantCache`] (proofs verify themselves; the manager re-checks every
//!   event). A skipped `rseq` within one wave's log raises `Gap`; `RESYNC`
//!   raises `Resync`.
//! - **Reconnect**: the web's backoff; then every subscription is sent again
//!   with its last cursors, the relay replays what was missed, and `Resync`
//!   lets the manager page through history in case the replay was cut short.
//! - **Writes**: `PUB` with the event and its grant proof; one round trip to
//!   `ACK` (accepted, duplicate or rejected with a reason) and a HostAck.
//! - **History and repair**: `HIST` pages by `rseq`, `FETCH` by event id, and
//!   `reconcile` compares id lists (`IDS`) until Negentropy replaces it.

use crate::crp::{self, AckStatus, ClientFrame, Item, RelayFrame, Role, WaveCursor};
use crate::grants::GrantCache;
use crate::model::*;
use crate::ports::{RightsSource, SyncIndex, Transport};
use client_core::ws::{Backoff, WEB_BACKOFF};
use client_core::wsio::{self, Io, Mailbox, Ws};
use client_events::revocation::SignedRevocation;
use client_events::verify::{GrantProof, SignedEvent};
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tungstenite::Message;

type Socket = Ws;

static NEXT_ADAPTER: AtomicU64 = AtomicU64::new(1);

/// How to reach one relay.
#[derive(Clone, Debug)]
pub struct RelayOptions {
    /// `ws://` or `wss://`.
    pub url: String,
    /// The network tag ([`crp::net`]); the relay refuses another.
    pub net: String,
    pub backoff: Backoff,
    /// How long a `PUB`, `HIST`, `FETCH` or `IDS` waits for its answer.
    pub request_timeout: Duration,
    /// Send `PING` after this long without traffic; reconnect after twice it.
    pub keepalive: Duration,
}

impl RelayOptions {
    pub fn new(url: &str, net: &str) -> RelayOptions {
        RelayOptions {
            url: url.into(),
            net: net.into(),
            backoff: WEB_BACKOFF,
            request_timeout: Duration::from_secs(10),
            keepalive: Duration::from_secs(30),
        }
    }
}

/// Counters, for diagnostics and the conformance suite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayStats {
    pub frames: u64,
    pub events: u64,
    pub gaps: u64,
    pub resyncs: u64,
    pub connects: u64,
    pub publishes: u64,
    /// Events discarded on purpose by [`RelayAdapter::lose_next`].
    pub lost_for_test: u64,
    /// Times the link dropped (killed on purpose included).
    pub drops: u64,
}

struct RSub {
    id: SubId,
    waves: Vec<String>,
    to: Sender<Tagged>,
    /// Last `(log epoch, rseq)` delivered, per lowercase wave.
    last: HashMap<String, (u64, u64)>,
}

struct Shared {
    status: LinkStatus,
    relay_id: String,
    log_epoch: u64,
    next_sub: SubId,
    subs: Vec<RSub>,
    pending: HashMap<u64, Sender<RelayFrame>>,
    /// Why the link last dropped, for requests that were waiting on it.
    last_drop: Option<String>,
    lose_next: usize,
    fail_publishes: usize,
    stats: RelayStats,
}

enum Cmd {
    Send(ClientFrame),
    Kill,
    Close,
}

/// One relay as a [`Transport`].
pub struct RelayAdapter {
    id: SourceId,
    opts: RelayOptions,
    grants: Arc<GrantCache>,
    shared: Arc<Mutex<Shared>>,
    cmd: Mailbox<Cmd>,
    pump: Mutex<Option<JoinHandle<()>>>,
    next_rid: AtomicU64,
}

impl std::fmt::Debug for RelayAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayAdapter")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn lock(m: &Mutex<Shared>) -> MutexGuard<'_, Shared> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn send(
    socket: &mut Socket,
    io: &mut Io,
    f: &ClientFrame,
    patience: Duration,
) -> Result<(), String> {
    let text = serde_json::to_string(f).map_err(|e| e.to_string())?;
    wsio::send(socket, io, Message::text(text), patience)
}

/// Connects, says `HELLO` and waits for `WELCOME`. The socket is watched by
/// `io` (non-blocking, never a receive timeout: see `client_core::wsio`).
fn open(opts: &RelayOptions, io: &mut Io) -> Result<(Socket, String, u64), String> {
    let deadline = Instant::now() + opts.request_timeout;
    let mut socket = wsio::connect(&opts.url, io, deadline)?;
    match hello(opts, io, &mut socket, deadline) {
        Ok((relay_id, log_epoch)) => Ok((socket, relay_id, log_epoch)),
        Err(e) => {
            io.forget(&mut socket);
            Err(e)
        }
    }
}

fn hello(
    opts: &RelayOptions,
    io: &mut Io,
    socket: &mut Socket,
    deadline: Instant,
) -> Result<(String, u64), String> {
    let hello = ClientFrame::Hello {
        v: crp::VERSION,
        net: opts.net.clone(),
        role: Role::Client,
    };
    send(socket, io, &hello, opts.request_timeout)?;
    loop {
        while let Some(m) = wsio::read(socket).map_err(|e| e.to_string())? {
            let Message::Text(t) = m else { continue };
            match serde_json::from_str::<RelayFrame>(t.as_str()) {
                Ok(RelayFrame::Welcome {
                    v,
                    relay_id,
                    log_epoch,
                    net,
                }) => {
                    if v != crp::VERSION || net != opts.net {
                        return Err(format!("relay speaks v{v} on {net}"));
                    }
                    return Ok((relay_id, log_epoch));
                }
                Ok(RelayFrame::Notice { msg }) => return Err(format!("relay refused: {msg}")),
                _ => {}
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("no WELCOME in time".into());
        }
        io.wait(Some(left));
    }
}

impl RelayAdapter {
    /// Connects to a relay; later losses reconnect by themselves.
    pub fn connect(
        opts: RelayOptions,
        grants: Arc<GrantCache>,
    ) -> Result<RelayAdapter, TransportError> {
        let mut io = Io::new().map_err(|e| TransportError::Network(e.to_string()))?;
        let (socket, relay_id, log_epoch) =
            open(&opts, &mut io).map_err(TransportError::Network)?;
        let host = opts
            .url
            .split("://")
            .nth(1)
            .unwrap_or(&opts.url)
            .trim_end_matches('/');
        let id = format!(
            "relay:{host}#{}",
            NEXT_ADAPTER.fetch_add(1, Ordering::Relaxed)
        );
        let shared = Arc::new(Mutex::new(Shared {
            status: LinkStatus::Open,
            relay_id,
            log_epoch,
            next_sub: 1,
            subs: Vec::new(),
            pending: HashMap::new(),
            last_drop: None,
            lose_next: 0,
            fail_publishes: 0,
            stats: RelayStats {
                connects: 1,
                ..RelayStats::default()
            },
        }));
        let (tx, rx) = Mailbox::new(&io);
        let pump = {
            let (id, opts, grants, shared) =
                (id.clone(), opts.clone(), grants.clone(), shared.clone());
            std::thread::spawn(move || pump(&id, &opts, &grants, &shared, &rx, io, socket))
        };
        Ok(RelayAdapter {
            id,
            opts,
            grants,
            shared,
            cmd: tx,
            pump: Mutex::new(Some(pump)),
            next_rid: AtomicU64::new(1),
        })
    }

    fn command(&self, c: Cmd) {
        let _ = self.cmd.send(c);
    }

    /// The relay's id, from its `WELCOME`.
    pub fn relay_id(&self) -> String {
        lock(&self.shared).relay_id.clone()
    }

    pub fn stats(&self) -> RelayStats {
        lock(&self.shared).stats
    }

    /// Test hook: discard the next `n` pushed events, as a lossy path would.
    pub fn lose_next(&self, n: usize) {
        lock(&self.shared).lose_next = n;
    }

    /// Test hook: fail the next `n` publishes before sending.
    pub fn fail_next_publishes(&self, n: usize) {
        lock(&self.shared).fail_publishes = n;
    }

    /// Drops the link as a network loss would; it reconnects with backoff.
    pub fn kill_link(&self) {
        self.command(Cmd::Kill);
    }

    /// Sends a request and waits for the answer with the same `rid`.
    fn request(&self, make: impl FnOnce(u64) -> ClientFrame) -> Result<RelayFrame, TransportError> {
        let rid = self.next_rid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        {
            let mut s = lock(&self.shared);
            if s.status != LinkStatus::Open {
                return Err(TransportError::Network(format!(
                    "relay link is {:?}",
                    s.status
                )));
            }
            s.pending.insert(rid, tx);
        }
        self.command(Cmd::Send(make(rid)));
        let answer = rx.recv_timeout(self.opts.request_timeout);
        let mut s = lock(&self.shared);
        s.pending.remove(&rid);
        match answer {
            Ok(RelayFrame::Err { reason, .. }) => Err(TransportError::Decode(reason)),
            Ok(f) => Ok(f),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(TransportError::Network(
                "no answer from the relay in time".into(),
            )),
            // The pump dropped the waiting request with the link.
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(TransportError::Network(format!(
                "relay link dropped: {}",
                s.last_drop.as_deref().unwrap_or("unknown reason")
            ))),
        }
    }

    fn items(&self, items: Vec<Item>) -> Vec<Envelope> {
        items
            .into_iter()
            .map(|i| {
                self.grants.insert(&i.grant);
                Envelope::Event {
                    event: Box::new(i.event),
                    receipts: Vec::new(),
                }
            })
            .collect()
    }
}

impl RelayAdapter {
    /// Publishes a wallet's revocation of a device grant, with the grant it
    /// names; relays check it and pass it on to their peers and clients.
    pub fn publish_revocation(
        &self,
        revocation: &SignedRevocation,
        grant: &GrantProof,
    ) -> Result<PublishAck, TransportError> {
        let (r, g) = (revocation.clone(), grant.clone());
        match self.request(|rid| ClientFrame::PubRev {
            rid,
            revocation: r,
            grant: Box::new(g),
        })? {
            RelayFrame::Ack { status, reason, .. } => Ok(PublishAck {
                event_id: revocation.grant_id.clone(),
                status: match status {
                    AckStatus::Accepted => PublishStatus::Accepted,
                    AckStatus::Duplicate => PublishStatus::Duplicate,
                    AckStatus::Rejected => PublishStatus::Rejected(reason.unwrap_or_default()),
                },
                receipts: Vec::new(),
            }),
            other => Err(TransportError::Decode(format!(
                "unexpected answer to PUB_REV: {other:?}"
            ))),
        }
    }
}

impl Drop for RelayAdapter {
    fn drop(&mut self) {
        self.command(Cmd::Close);
        if let Some(h) = self.pump.lock().ok().and_then(|mut p| p.take()) {
            let _ = h.join();
        }
    }
}

fn emit(s: &mut Shared, source: &SourceId, sub: SubId, signal: Signal, received: Instant) {
    if let Some(x) = s.subs.iter().find(|x| x.id == sub) {
        let _ = x.to.send(Tagged {
            source: source.clone(),
            sub,
            session: 0,
            signal,
            received,
        });
    }
}

fn on_frame(
    source: &SourceId,
    grants: &GrantCache,
    shared: &Mutex<Shared>,
    f: RelayFrame,
    received: Instant,
) {
    let mut s = lock(shared);
    s.stats.frames += 1;
    match f {
        RelayFrame::Ev {
            sid,
            wave,
            log_epoch,
            item,
            receipts,
        } => {
            if s.lose_next > 0 {
                s.lose_next -= 1;
                s.stats.lost_for_test += 1;
                return;
            }
            let item = *item;
            grants.insert(&item.grant);
            let w = wave.to_ascii_lowercase();
            let Some(sub) = s.subs.iter_mut().find(|x| x.id == sid) else {
                return;
            };
            let gap = match sub.last.get(&w) {
                Some(&(e, r)) if e == log_epoch && item.rseq > r + 1 => Some(r + 1),
                _ => None,
            };
            let last = sub.last.entry(w).or_insert((log_epoch, 0));
            if last.0 != log_epoch || item.rseq > last.1 {
                *last = (log_epoch, item.rseq);
            }
            s.stats.events += 1;
            if let Some(expected) = gap {
                s.stats.gaps += 1;
                let hint = GapHint::Rseq {
                    log_epoch,
                    expected,
                    got: item.rseq,
                };
                emit(
                    &mut s,
                    source,
                    sid,
                    Signal::Gap {
                        wave: wave.clone(),
                        hint,
                    },
                    received,
                );
            }
            let relay_id = s.relay_id.clone();
            let signal = Signal::Event {
                cursor: Some(Cursor {
                    source: source.clone(),
                    wave: wave.clone(),
                    at: Position::Rseq {
                        log_epoch,
                        rseq: item.rseq,
                    },
                }),
                receipts: receipts
                    .into_iter()
                    .map(|r| Receipt::HostAck {
                        relay_id: r.relay_id,
                        received_at_ms: r.received_at,
                        signature: Vec::new(),
                    })
                    .collect(),
                prov: Provenance {
                    source: relay_id,
                    coverage: None,
                },
                event: Box::new(item.event),
            };
            emit(&mut s, source, sid, signal, received);
        }
        RelayFrame::Resync { sid, wave } => {
            s.stats.resyncs += 1;
            if let Some(sub) = s.subs.iter_mut().find(|x| x.id == sid) {
                sub.last.remove(&wave.to_ascii_lowercase());
            }
            let signal = Signal::Resync {
                sub: sid,
                reason: ResyncReason::CursorTooOld,
            };
            emit(&mut s, source, sid, signal, received);
        }
        RelayFrame::Ack { rid, .. }
        | RelayFrame::Res { rid, .. }
        | RelayFrame::IdsRes { rid, .. }
        | RelayFrame::Err { rid: Some(rid), .. } => {
            if let Some(tx) = s.pending.remove(&rid) {
                let _ = tx.send(f);
            }
        }
        RelayFrame::Rev { revocation, grant } => {
            // Kept only if the grant's wallet signed it.
            grants.insert_revocation(&revocation, &grant);
        }
        RelayFrame::Eose { .. }
        | RelayFrame::Err { rid: None, .. }
        | RelayFrame::Welcome { .. }
        | RelayFrame::Pong
        | RelayFrame::Notice { .. } => {}
    }
}

/// Records and logs why the link dropped. Never silent: a drop the
/// application did not ask for is a fault to find.
fn dropped(source: &SourceId, shared: &Mutex<Shared>, why: &str) {
    eprintln!("relay link {source} dropped: {why}");
    let mut s = lock(shared);
    s.last_drop = Some(why.to_string());
    s.stats.drops += 1;
}

/// Every subscription again, from its last cursors.
fn resubscribe(
    socket: &mut Socket,
    io: &mut Io,
    s: &Shared,
    patience: Duration,
) -> Result<(), String> {
    for sub in &s.subs {
        let since = sub
            .last
            .iter()
            .map(|(w, (e, r))| WaveCursor {
                wave: w.clone(),
                log_epoch: *e,
                rseq: *r,
            })
            .collect();
        send(
            socket,
            io,
            &ClientFrame::Sub {
                sid: sub.id,
                waves: sub.waves.clone(),
                since,
                from_start: false,
            },
            patience,
        )?;
    }
    Ok(())
}

fn unit_random() -> f64 {
    // Jitter only: the clock's sub-second bits, mixed with a per-call
    // counter so adapters reconnecting in the same millisecond still spread.
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let n = CALLS.fetch_add(1, Ordering::Relaxed);
    let x = (now_ms() ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    (x >> 11) as f64 / (1u64 << 53) as f64
}

/// The link's thread: it owns the socket, sleeps until the socket is
/// ready, a command arrives or a keepalive or reconnect is due, and never
/// polls with receive timeouts.
fn pump(
    source: &SourceId,
    opts: &RelayOptions,
    grants: &GrantCache,
    shared: &Mutex<Shared>,
    commands: &Receiver<Cmd>,
    mut io: Io,
    first: Socket,
) {
    let patience = opts.request_timeout;
    let mut socket = Some(first);
    let mut attempt = 0u32;
    let mut next_attempt = Instant::now();
    let mut last_rx = Instant::now();
    let mut pinged = false;
    // Drops the link, if there is one, recording why. A second drop (a kill
    // queued while the link was down) records nothing, so the real reason
    // stays for requests waiting on it.
    let lose = |socket: &mut Option<Socket>, io: &mut Io, why: &str| {
        let Some(mut s) = socket.take() else {
            return false;
        };
        dropped(source, shared, why);
        io.forget(&mut s);
        true
    };
    loop {
        loop {
            match commands.try_recv() {
                Ok(Cmd::Send(f)) => {
                    if let Some(s) = socket.as_mut()
                        && let Err(e) = send(s, &mut io, &f, patience)
                    {
                        lose(&mut socket, &mut io, &format!("send failed: {e}"));
                        next_attempt = Instant::now() + opts.backoff.delay(attempt, unit_random());
                    }
                }
                Ok(Cmd::Kill) => {
                    if lose(&mut socket, &mut io, "killed on request") {
                        next_attempt = Instant::now() + opts.backoff.delay(attempt, unit_random());
                    }
                }
                Ok(Cmd::Close) | Err(TryRecvError::Disconnected) => {
                    if let Some(mut s) = socket.take() {
                        wsio::close(&mut s, &mut io);
                    }
                    lock(shared).status = LinkStatus::Closed;
                    return;
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        let Some(s) = socket.as_mut() else {
            {
                let mut sh = lock(shared);
                sh.status = LinkStatus::Reconnecting;
                // Requests waiting on the dead link fail now, not at their timeout.
                sh.pending.clear();
            }
            let now = Instant::now();
            if now < next_attempt {
                // A command (close) wakes this early.
                io.wait(Some(next_attempt - now));
                continue;
            }
            attempt += 1;
            match open(opts, &mut io) {
                Ok((mut fresh, relay_id, log_epoch)) => {
                    let mut sh = lock(shared);
                    sh.relay_id = relay_id;
                    sh.log_epoch = log_epoch;
                    sh.stats.connects += 1;
                    match resubscribe(&mut fresh, &mut io, &sh, patience) {
                        Ok(()) => {
                            sh.status = LinkStatus::Open;
                            attempt = 0;
                            last_rx = Instant::now();
                            pinged = false;
                            let received = Instant::now();
                            let subs: Vec<SubId> = sh.subs.iter().map(|x| x.id).collect();
                            for sub in subs {
                                let signal = Signal::Resync {
                                    sub,
                                    reason: ResyncReason::Reconnected,
                                };
                                emit(&mut sh, source, sub, signal, received);
                            }
                            drop(sh);
                            socket = Some(fresh);
                        }
                        Err(e) => {
                            drop(sh);
                            io.forget(&mut fresh);
                            dropped(source, shared, &format!("resubscribe failed: {e}"));
                            next_attempt =
                                Instant::now() + opts.backoff.delay(attempt, unit_random());
                        }
                    }
                }
                Err(_) => {
                    next_attempt = Instant::now() + opts.backoff.delay(attempt, unit_random());
                }
            }
            continue;
        };
        // Everything received so far (readiness is edge-triggered).
        let mut fault = None;
        loop {
            match wsio::read(s) {
                Ok(None) => break,
                Ok(Some(Message::Text(t))) => {
                    last_rx = Instant::now();
                    pinged = false;
                    let received = Instant::now();
                    if t.len() <= crp::MAX_FRAME_BYTES
                        && let Ok(f) = serde_json::from_str::<RelayFrame>(t.as_str())
                    {
                        on_frame(source, grants, shared, f, received);
                    }
                }
                Ok(Some(Message::Close(c))) => {
                    fault = Some(format!("the relay closed the link ({c:?})"));
                    break;
                }
                Ok(Some(_)) => last_rx = Instant::now(),
                Err(e) => {
                    fault = Some(format!("read failed: {e}"));
                    break;
                }
            }
        }
        let quiet = last_rx.elapsed();
        if fault.is_none() && quiet > opts.keepalive * 2 {
            fault = Some("no traffic after a ping".into());
        } else if fault.is_none() && quiet > opts.keepalive && !pinged {
            pinged = true;
            if let Err(e) = send(s, &mut io, &ClientFrame::Ping, patience) {
                fault = Some(format!("ping failed: {e}"));
            }
        }
        if let Some(why) = fault {
            lose(&mut socket, &mut io, &why);
            next_attempt = Instant::now() + opts.backoff.delay(attempt, unit_random());
            continue;
        }
        // Sleep until traffic, a command, or the next keepalive step.
        let step = if pinged {
            opts.keepalive * 2
        } else {
            opts.keepalive
        };
        io.wait(Some(
            step.saturating_sub(last_rx.elapsed())
                .max(Duration::from_millis(1)),
        ));
    }
}

impl Transport for RelayAdapter {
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
            max_live_waves: 500,
        }
    }

    fn status(&self) -> LinkStatus {
        lock(&self.shared).status.clone()
    }

    fn publish(&self, event: &SignedEvent) -> Result<PublishAck, TransportError> {
        {
            let mut s = lock(&self.shared);
            if s.fail_publishes > 0 {
                s.fail_publishes -= 1;
                return Err(TransportError::Network(
                    "injected failure before sending".into(),
                ));
            }
            s.stats.publishes += 1;
        }
        let grant = self
            .grants
            .grant(&event.auth_ref)
            .ok_or(TransportError::Unsupported(
                "no grant proof for this event's authRef",
            ))?;
        let size = crp::item_bytes(&Item {
            rseq: 0,
            event: event.clone(),
            grant: grant.clone(),
        });
        if size > crp::MAX_ITEMS_BYTES {
            return Err(TransportError::Unsupported(
                "event too large for a CRP v1 frame",
            ));
        }
        let ev = event.clone();
        match self.request(|rid| ClientFrame::Pub {
            rid,
            event: Box::new(ev),
            grant: Box::new(grant),
        })? {
            RelayFrame::Ack {
                status,
                reason,
                host_ack,
                ..
            } => Ok(PublishAck {
                event_id: event.id.clone(),
                status: match status {
                    AckStatus::Accepted => PublishStatus::Accepted,
                    AckStatus::Duplicate => PublishStatus::Duplicate,
                    AckStatus::Rejected => PublishStatus::Rejected(reason.unwrap_or_default()),
                },
                receipts: host_ack
                    .map(|h| Receipt::HostAck {
                        relay_id: h.relay_id,
                        received_at_ms: h.received_at,
                        signature: Vec::new(),
                    })
                    .into_iter()
                    .collect(),
            }),
            other => Err(TransportError::Decode(format!(
                "unexpected answer to PUB: {other:?}"
            ))),
        }
    }

    fn subscribe(
        &self,
        filter: Filter,
        since: Option<Cursor>,
        to: Sender<Tagged>,
    ) -> Result<SubId, TransportError> {
        let Filter::Waves(waves) = filter else {
            return Err(TransportError::Unsupported(
                "relay v1 carries wave filters only",
            ));
        };
        if waves.is_empty() || waves.len() > self.caps().max_live_waves {
            return Err(TransportError::Unsupported(
                "between 1 and 500 waves per subscription",
            ));
        }
        let mut s = lock(&self.shared);
        let id = s.next_sub;
        s.next_sub += 1;
        let mut last = HashMap::new();
        if let Some(Cursor {
            wave,
            at: Position::Rseq { log_epoch, rseq },
            ..
        }) = since
            && waves.iter().any(|w| w.eq_ignore_ascii_case(&wave))
        {
            last.insert(wave.to_ascii_lowercase(), (log_epoch, rseq));
        }
        let since = last
            .iter()
            .map(|(w, (e, r))| WaveCursor {
                wave: w.clone(),
                log_epoch: *e,
                rseq: *r,
            })
            .collect();
        s.subs.push(RSub {
            id,
            waves: waves.clone(),
            to,
            last,
        });
        drop(s);
        self.command(Cmd::Send(ClientFrame::Sub {
            sid: id,
            waves,
            since,
            from_start: false,
        }));
        Ok(id)
    }

    fn unsubscribe(&self, sub: SubId) {
        lock(&self.shared).subs.retain(|x| x.id != sub);
        self.command(Cmd::Send(ClientFrame::Unsub { sid: sub }));
    }

    fn history(
        &self,
        wave: &WaveRef,
        page: Keyset,
        limit: u16,
    ) -> Result<Page<Envelope>, TransportError> {
        let epoch = lock(&self.shared).log_epoch;
        let after = match page {
            Keyset::Latest => None,
            // A cursor from another log epoch says nothing about this log.
            Keyset::After(Position::Rseq { log_epoch, rseq }) => {
                Some(if log_epoch == epoch { rseq } else { 0 })
            }
            _ => return Err(TransportError::Unsupported("relay history pages by rseq")),
        };
        let limit = limit.clamp(1, crp::MAX_PAGE);
        let w = wave.clone();
        match self.request(|rid| ClientFrame::Hist {
            rid,
            wave: w,
            after,
            limit,
        })? {
            RelayFrame::Res {
                log_epoch,
                items,
                more,
                ..
            } => {
                let last = items.last().map(|i| i.rseq);
                let next = match (more, last) {
                    (true, Some(rseq)) => Some(Keyset::After(Position::Rseq { log_epoch, rseq })),
                    _ => None,
                };
                Ok(Page {
                    items: self.items(items),
                    next,
                    prov: Provenance {
                        source: self.id.clone(),
                        coverage: None,
                    },
                })
            }
            other => Err(TransportError::Decode(format!(
                "unexpected answer to HIST: {other:?}"
            ))),
        }
    }

    fn fetch(&self, ids: &[ItemRef]) -> Result<Vec<Envelope>, TransportError> {
        let mut want = Vec::new();
        for id in ids {
            match id {
                ItemRef::Event(e) => want.push(client_codec::hex::encode_0x(e)),
                ItemRef::LegacyDrop(_) => {
                    return Err(TransportError::Unsupported("legacy drops on a relay"));
                }
            }
        }
        let mut out = Vec::new();
        // An answer stops at the frame budget: ask again for what is left,
        // until an answer brings nothing new (the relay holds no more).
        while !want.is_empty() {
            let ids: Vec<String> = want
                .iter()
                .take(usize::from(crp::MAX_PAGE))
                .cloned()
                .collect();
            let items = match self.request(|rid| ClientFrame::Fetch { rid, ids })? {
                RelayFrame::Res { items, .. } => items,
                other => {
                    return Err(TransportError::Decode(format!(
                        "unexpected answer to FETCH: {other:?}"
                    )));
                }
            };
            if items.is_empty() {
                break;
            }
            want.retain(|w| !items.iter().any(|i| i.event.id.eq_ignore_ascii_case(w)));
            out.extend(self.items(items));
        }
        Ok(out)
    }

    fn fetch_body(&self, _: &[u8; 32]) -> Result<String, TransportError> {
        Err(TransportError::Unsupported(
            "relay v1 carries bodies inline",
        ))
    }

    fn reconcile(
        &self,
        wave: &WaveRef,
        window: TimeWindow,
        local: &dyn SyncIndex,
    ) -> Result<SyncReport, TransportError> {
        let w = wave.clone();
        let remote: BTreeSet<String> = match self.request(|rid| ClientFrame::Ids {
            rid,
            wave: w,
            from_ms: window.from_ms,
            to_ms: window.to_ms,
        })? {
            RelayFrame::IdsRes { ids, .. } => ids
                .into_iter()
                .map(|(_, id)| id.to_ascii_lowercase())
                .collect(),
            other => {
                return Err(TransportError::Decode(format!(
                    "unexpected answer to IDS: {other:?}"
                )));
            }
        };
        let mine: BTreeSet<String> = local
            .events_in(wave, window)
            .into_iter()
            .map(|(_, id)| client_codec::hex::encode_0x(&id))
            .collect();
        let missing: Vec<ItemRef> = remote
            .difference(&mine)
            .filter_map(|id| client_codec::hex::decode_fixed::<32>(id).map(ItemRef::Event))
            .collect();
        let fetched = if missing.is_empty() {
            Vec::new()
        } else {
            self.fetch(&missing)?
        };
        Ok(SyncReport {
            fetched,
            missing_there: mine
                .difference(&remote)
                .filter_map(|id| client_codec::hex::decode_fixed::<32>(id).map(ItemRef::Event))
                .collect(),
            rounds: 1,
        })
    }

    fn send_ephemeral(&self, _: &WaveRef, _: EphemeralKind) -> Result<(), TransportError> {
        Err(TransportError::Unsupported(
            "relay v1 carries no ephemeral signals",
        ))
    }
}
