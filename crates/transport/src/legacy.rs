//! Adapter #1 (R16 section 13, step L0): today's 6529.io behind the
//! [`Transport`] port, speaking the live frame contracts (FRAME-CONTRACTS)
//! through the core's existing pieces: `ws::WsTransport` for the app socket
//! (`AUTHENTICATE`, `SUBSCRIBE_TO_WAVE`, `resync_v1`, `batch_v1`, the typing
//! socket, heartbeat and reconnect) and `api::HttpApi` for REST.
//!
//! - **Live.** A pump thread owns the socket and turns its frames into
//!   [`Signal`]s: `DROP_UPDATE` and resolved `DROP_UPDATE_REF` become
//!   `LegacyDrop`, `DROP_DELETE` `Deleted`, `WAVE_ACTIVITY` `Activity`,
//!   `READ_STATE` `ReadState`, `USER_IS_TYPING` `Ephemeral`, `WAVES_CHANGED`
//!   a `Wake`, and `RESYNC_REQUIRED` or a reconnect a `Resync` for every
//!   subscription.
//! - **Token rotation.** [`LegacyAdapter::reauthenticate`] hands the socket a
//!   fresh access token; a same-identity token re-authenticates the open
//!   connection in place (`ws::WsTransport::reauthenticate`). After the
//!   server refuses a token the link is `Failed` until a newer one arrives.
//!   A token of another account ends the drop lookups of the previous one
//!   and changes the session: nothing read for the previous account is sent
//!   until it is back, and signals already sent carry the old session.
//! - **E2EE hints.** `E2EE_*` frames become `Wake` signals with
//!   [`WakeReason::E2ee`] for `Inbox` subscriptions. This path has no inbox
//!   addresses: the socket is authenticated as the profile, so an `Inbox`
//!   subscription (its address is not used) receives the profile's E2EE
//!   hints, and the wake-ups and resyncs every subscription receives.
//! - **Gaps.** For each wave the adapter keeps the highest serial it has
//!   delivered (seeded from the subscription's cursor). A new drop whose
//!   `prev_serial_no` is above it reveals a gap at once: a `Gap` signal goes
//!   out before the drop (FRAME-CONTRACTS section 6).
//! - **One live wave.** The app socket subscribes to one open wave at a
//!   time, so a second wave subscription is refused; followed waves arrive
//!   as `Activity`.
//! - **Writes.** A signed event becomes today's REST write with its
//!   `device_signature`: `POST /drops`, `POST /drops/{id}` (edit),
//!   `DELETE /drops/{id}`, and `POST`/`DELETE /drops/{id}/reaction`.
//! - **History** is the v2 wave page by serial; there is no event-id fetch,
//!   body-by-hash or Negentropy on this path.

use crate::model::*;
use crate::ports::{SyncIndex, Transport};
use client_core::api::{Api, ApiError, DropRecord, HttpApi, Page as ApiPage};
use client_core::session::identity_key;
use client_core::transport::{Inbound, Transport as FrameSource};
use client_core::ws::{Purpose, STAGING_WS, WsError, WsOptions, WsStats, WsTransport};
use client_events::verify::SignedEvent;
use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// REST as this adapter needs it: the core's `Api` reads plus raw writes.
pub trait LegacyRest: Api {
    /// Adapters with mutable credentials must check the identity against
    /// the same credential snapshot used to send the request.
    fn send_for(
        &self,
        account: Option<&str>,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        if self.posting_account().as_deref() != account {
            return Err(ApiError::AccountChanged);
        }
        self.send(method, path, body)
    }

    /// Sends `method` (`POST` or `DELETE`) to `path` under the API base.
    fn send(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError>;
}

impl LegacyRest for HttpApi {
    fn send_for(
        &self,
        account: Option<&str>,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        self.write_drop_for(account, method, path, body)
    }

    fn send(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        match method {
            "DELETE" => self.delete(path, body, true),
            _ => self.post(path, body, true),
        }
    }
}

/// The socket as this adapter drives it: the core's frame source plus the
/// controls the pump needs.
pub trait LegacySocket: FrameSource + Send {
    fn send_typing(&mut self) -> Result<(), String>;
    /// Drops the link as a network loss would (tests, network changes).
    fn kill(&mut self);
    fn is_connected(&self) -> bool;
    /// A fresh access token for the link (in place when it can be).
    fn reauthenticate(&mut self, token: String) {
        let _ = token;
    }
    /// Who the link is authenticated as (`session::identity_key`), when the
    /// socket can say.
    fn identity(&self) -> Option<String> {
        None
    }
    /// The socket's own counters, when it has them.
    fn ws_stats(&self) -> Option<WsStats> {
        None
    }
}

impl LegacySocket for WsTransport {
    fn send_typing(&mut self) -> Result<(), String> {
        WsTransport::send_typing(self).map_err(|e| e.to_string())
    }
    fn kill(&mut self) {
        WsTransport::kill(self);
    }
    fn is_connected(&self) -> bool {
        WsTransport::is_connected(self)
    }
    fn reauthenticate(&mut self, token: String) {
        WsTransport::reauthenticate(self, token);
    }
    fn identity(&self) -> Option<String> {
        WsTransport::identity(self).map(str::to_string)
    }
    fn ws_stats(&self) -> Option<WsStats> {
        Some(self.stats)
    }
}

/// Counters, for diagnostics and the conformance suite.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LegacyStats {
    pub frames: u64,
    pub drops: u64,
    pub refs_fetched: u64,
    pub gaps: u64,
    pub resyncs: u64,
    pub publishes: u64,
    /// Frames discarded on purpose by [`LegacyAdapter::drop_next_frames`].
    pub dropped_for_test: u64,
}

struct SubEntry {
    id: SubId,
    filter: Filter,
    to: Sender<Tagged>,
}

/// Failed lookups kept for a retry. Beyond it only the resync runs, and
/// history after the cursor can miss an edit of an older drop.
const MAX_PENDING: usize = 256;
/// The longest delay scheduled between two retries of one lookup.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(300);

/// A drop whose lookup failed, by ID in [`Shared`].
struct PendingRef {
    wave: String,
    /// The subscriptions that followed the Wave when the reference arrived.
    subs: Vec<SubId>,
    due: Instant,
    delay: Duration,
    generation: u64,
}

struct Shared {
    status: LinkStatus,
    next_sub: SubId,
    subs: Vec<SubEntry>,
    /// Highest serial delivered (or resumed from), per lowercase wave id.
    hwm: HashMap<String, i64>,
    /// Lookups to try again. A resync starts after the cursor and misses
    /// edits of drops already stored.
    pending_refs: HashMap<String, PendingRef>,
    /// The account of the last token handed over; `None` until it is known.
    identity: Option<String>,
    /// Goes up when the account changes or the adapter closes. The pump keeps
    /// its own copy, which stays behind until the socket has the new token.
    epoch: u64,
    /// The known accounts so far. An account's place here is its session,
    /// so signals that wait during a switch there and back stay valid.
    accounts: Vec<String>,
    /// The session of `identity`; every signal carries it. Closing keeps it.
    session: u64,
    drop_next: usize,
    fail_publishes: usize,
    stats: LegacyStats,
    ws: Option<WsStats>,
}

enum Cmd {
    Subscribe(Option<String>),
    Typing,
    Kill,
    /// A token, and the epoch and session of its account.
    Reauthenticate(String, u64, u64),
    Close,
}

static NEXT_SOCKET: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Today's 6529.io as a [`Transport`].
pub struct LegacyAdapter {
    id: SourceId,
    rest: Arc<dyn LegacyRest + Send + Sync>,
    shared: Arc<Mutex<Shared>>,
    cmd: Mutex<Sender<Cmd>>,
    pump: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for LegacyAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyAdapter")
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

impl LegacyAdapter {
    /// Connects the app socket to staging (`wss://ws.staging.6529.io`,
    /// `batch_v1`), authenticated with `token` when given.
    pub fn connect_staging(
        rest: Arc<HttpApi>,
        token: Option<String>,
    ) -> Result<LegacyAdapter, WsError> {
        let mut opts = WsOptions::new(STAGING_WS, token, Purpose::App);
        opts.caps = vec!["batch_v1".into()];
        let socket = WsTransport::connect(opts)?;
        // Each socket is its own source: coverage counts sources.
        let n = NEXT_SOCKET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(LegacyAdapter::start(
            format!("legacy:ws.staging.6529.io#{n}"),
            rest,
            Box::new(socket),
        ))
    }

    /// Starts the adapter on an open socket.
    pub fn start(
        id: SourceId,
        rest: Arc<dyn LegacyRest + Send + Sync>,
        socket: Box<dyn LegacySocket>,
    ) -> LegacyAdapter {
        let identity = socket.identity();
        let shared = Arc::new(Mutex::new(Shared {
            status: if socket.is_connected() {
                LinkStatus::Open
            } else {
                LinkStatus::Connecting
            },
            next_sub: 1,
            subs: Vec::new(),
            hwm: HashMap::new(),
            pending_refs: HashMap::new(),
            accounts: identity.iter().cloned().collect(),
            identity,
            epoch: 0,
            session: 0,
            drop_next: 0,
            fail_publishes: 0,
            stats: LegacyStats::default(),
            ws: None,
        }));
        let (tx, rx) = mpsc::channel();
        let pump = {
            let (id, rest, shared) = (id.clone(), rest.clone(), shared.clone());
            std::thread::spawn(move || pump(&id, rest, &shared, &rx, socket))
        };
        LegacyAdapter {
            id,
            rest,
            shared,
            cmd: Mutex::new(tx),
            pump: Mutex::new(Some(pump)),
        }
    }

    fn command(&self, c: Cmd) {
        if let Ok(tx) = self.cmd.lock() {
            let _ = tx.send(c);
        }
    }

    pub fn stats(&self) -> LegacyStats {
        lock(&self.shared).stats
    }

    /// Test hook: silently discard the next `n` drop frames, as a gateway
    /// that loses frames would. Used to prove `prev_serial_no` gap repair
    /// against a live server.
    pub fn drop_next_frames(&self, n: usize) {
        lock(&self.shared).drop_next = n;
    }

    /// Test hook: fail the next `n` publishes before sending, as a network
    /// loss would.
    pub fn fail_next_publishes(&self, n: usize) {
        lock(&self.shared).fail_publishes = n;
    }

    /// Drops the link; it reconnects with backoff and signals `Resync`.
    pub fn kill_link(&self) {
        self.command(Cmd::Kill);
    }

    /// Hands the socket a fresh access token (a rotated session token). The
    /// REST side's token is the caller's to update, before this call.
    ///
    /// Another account's token (by the rule of `WsTransport::reauthenticate`)
    /// ends every drop lookup of the previous account: none of their answers
    /// is delivered once this returns. While the account is not known, a
    /// token counts as another account's.
    ///
    /// Between two known accounts, no other event read for the previous one
    /// is sent either. Signals sent before this call stay in their channels
    /// with the old [`Tagged::session`], which is current again once that
    /// account is back.
    pub fn reauthenticate(&self, token: String) {
        let mut s = lock(&self.shared);
        let identity = Some(identity_key(Some(&token)));
        if s.identity != identity {
            set_identity(&mut s, identity);
            end_lookups(&mut s);
        }
        // Sent under the lock: the socket gets the tokens in this order.
        self.command(Cmd::Reauthenticate(token, s.epoch, s.session));
    }

    /// The socket's counters (connects, reconnects, in-place re-auths), as
    /// of the pump's last turn.
    pub fn ws_stats(&self) -> Option<WsStats> {
        lock(&self.shared).ws
    }

    /// Closes the adapter for good (status `Closed`): 6529.io is gone for
    /// this client, and a `DeliveryManager` fails over to other sources.
    pub fn close(&self) {
        end_lookups(&mut lock(&self.shared));
        self.command(Cmd::Close);
    }

    fn write(
        &self,
        account: Option<&str>,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<Option<DropRecord>, Result<PublishAck, TransportError>> {
        match self.rest.send_for(account, method, path, body) {
            Ok(v) if v.get("id").is_some() && v.get("serial_no").is_some() => {
                let wave = v
                    .get("wave")
                    .and_then(|w| w.get("id"))
                    .and_then(|w| w.as_str())
                    .unwrap_or_default()
                    .to_string();
                Ok(DropRecord::from_api(&wave, &v).ok())
            }
            Ok(_) => Ok(None),
            Err(ApiError::AccountChanged) => Err(Err(TransportError::AccountChanged)),
            Err(e) if e.retryable() => Err(Err(TransportError::Network(e.to_string()))),
            // An expired sign-in says nothing about the event itself.
            Err(e @ ApiError::Http { status: 401, .. }) => {
                Err(Err(TransportError::Network(e.to_string())))
            }
            Err(ApiError::Http { status, body }) => Err(Ok(PublishAck {
                event_id: String::new(),
                status: PublishStatus::Rejected(format!(
                    "HTTP {status}: {}",
                    body.chars().take(200).collect::<String>()
                )),
                receipts: Vec::new(),
            })),
            Err(e) => Err(Err(TransportError::Decode(e.to_string()))),
        }
    }
}

impl Drop for LegacyAdapter {
    fn drop(&mut self) {
        self.command(Cmd::Close);
        if let Some(h) = self.pump.lock().ok().and_then(|mut p| p.take()) {
            let _ = h.join();
        }
    }
}

fn emit(
    shared: &mut Shared,
    source: &SourceId,
    received: Instant,
    pick: impl Fn(&Filter) -> bool,
    signal: &Signal,
) {
    emit_all(shared, source, received, pick, |_| signal.clone());
}

fn emit_all(
    shared: &mut Shared,
    source: &SourceId,
    received: Instant,
    pick: impl Fn(&Filter) -> bool,
    make: impl Fn(SubId) -> Signal,
) {
    emit_to(shared, source, received, |s| pick(&s.filter), make);
}

fn emit_to(
    shared: &mut Shared,
    source: &SourceId,
    received: Instant,
    pick: impl Fn(&SubEntry) -> bool,
    make: impl Fn(SubId) -> Signal,
) {
    let session = shared.session;
    shared.subs.retain(|s| {
        !pick(s)
            || s.to
                .send(Tagged {
                    source: source.clone(),
                    sub: s.id,
                    session,
                    signal: make(s.id),
                    received,
                })
                .is_ok()
    });
    prune_refs(shared);
}

/// Forgets the retries whose subscriptions have all ended, even if a later
/// one follows the same Wave. A failed send can end a subscription too.
fn prune_refs(shared: &mut Shared) {
    let subs = &shared.subs;
    shared.pending_refs.retain(|_, p| any_open(subs, &p.subs));
}

fn any_open(subs: &[SubEntry], ids: &[SubId]) -> bool {
    subs.iter().any(|x| ids.contains(&x.id))
}

/// The first known account keeps session 0, in which its earlier signals
/// were sent.
fn set_identity(shared: &mut Shared, identity: Option<String>) {
    if let Some(id) = &identity {
        let known = shared.accounts.iter().position(|a| a == id);
        let place = known.unwrap_or_else(|| {
            shared.accounts.push(id.clone());
            shared.accounts.len() - 1
        });
        shared.session = place as u64;
    }
    shared.identity = identity;
}

/// Ends the queued and running lookups. A running one finds its entry gone
/// or the epoch changed, and its answer is ignored.
fn end_lookups(shared: &mut Shared) {
    shared.epoch += 1;
    shared.pending_refs.clear();
}

/// The result of a lookup goes only to `subs`, those that were open when its
/// reference arrived. A later one has what its own history request found.
fn deliver_ref(
    shared: &mut Shared,
    source: &SourceId,
    received: Instant,
    drop: DropRecord,
    subs: &[SubId],
) {
    shared.pending_refs.remove(&drop.id);
    let wave = drop.wave_id.to_ascii_lowercase();
    // The mark moves past this drop only if every subscription gets it. The
    // first mark is set before it otherwise, so that the next gap shows.
    let all = shared
        .subs
        .iter()
        .all(|x| !x.filter.has_wave(&wave) || subs.contains(&x.id));
    let seen = drop.serial_no - i64::from(!all);
    let h = shared.hwm.entry(wave.clone()).or_insert(seen);
    if all {
        *h = (*h).max(seen);
    }
    shared.stats.drops += 1;
    let signal = drop_signal(source, drop, LegacyFrameKind::Ref);
    emit_to(
        shared,
        source,
        received,
        |x| subs.contains(&x.id) && x.filter.has_wave(&wave),
        |_| signal.clone(),
    );
}

fn drop_signal(source: &SourceId, drop: DropRecord, frame: LegacyFrameKind) -> Signal {
    Signal::LegacyDrop {
        cursor: Cursor {
            source: source.clone(),
            wave: drop.wave_id.clone(),
            at: Position::Serial(drop.serial_no),
        },
        drop: Box::new(drop),
        frame,
    }
}

fn deliver_drop(
    shared: &mut Shared,
    source: &SourceId,
    received: Instant,
    drop: DropRecord,
    prev: Option<Option<i64>>,
) {
    shared.pending_refs.remove(&drop.id);
    let wave = drop.wave_id.to_ascii_lowercase();
    let have = shared.hwm.get(&wave).copied();
    if let (Some(Some(p)), Some(h)) = (prev, have)
        && p > h
    {
        shared.stats.gaps += 1;
        let gap = Signal::Gap {
            wave: drop.wave_id.clone(),
            hint: GapHint::PrevSerial {
                have: h,
                prev: p,
                at: drop.serial_no,
            },
        };
        emit(shared, source, received, |f| f.has_wave(&wave), &gap);
    }
    shared.hwm.insert(
        wave.clone(),
        have.map_or(drop.serial_no, |h| h.max(drop.serial_no)),
    );
    shared.stats.drops += 1;
    let signal = drop_signal(source, drop, LegacyFrameKind::Update);
    emit(shared, source, received, |f| f.has_wave(&wave), &signal);
}

fn handle(
    source: &SourceId,
    rest: &dyn LegacyRest,
    shared: &Mutex<Shared>,
    (epoch, session): (u64, u64),
    ev: Inbound,
    received: Instant,
) {
    let mut s = lock(shared);
    if s.session != session {
        // Read for another account.
        return;
    }
    match ev {
        Inbound::Drop {
            drop, prev_serial, ..
        } => {
            if s.drop_next > 0 {
                s.drop_next -= 1;
                s.stats.dropped_for_test += 1;
                return;
            }
            deliver_drop(&mut s, source, received, *drop, prev_serial);
        }
        Inbound::DropRef {
            wave_id, drop_id, ..
        } => {
            let subs: Vec<SubId> = s
                .subs
                .iter()
                .filter(|x| x.filter.has_wave(&wave_id))
                .map(|x| x.id)
                .collect();
            // Another epoch: the socket still has the previous account.
            if subs.is_empty() || s.epoch != epoch {
                return;
            }
            drop(s);
            let fetched = rest.drop_by_id(&drop_id);
            let mut s = lock(shared);
            s.stats.refs_fetched += 1;
            if s.epoch != epoch || !any_open(&s.subs, &subs) {
                return;
            }
            s.pending_refs.remove(&drop_id);
            match fetched {
                Ok(d) => deliver_ref(&mut s, source, received, d, &subs),
                Err(e) => {
                    if e.retryable() && s.pending_refs.len() < MAX_PENDING {
                        let delay = Duration::from_secs(1);
                        let generation = s.stats.refs_fetched;
                        s.pending_refs.insert(
                            drop_id,
                            PendingRef {
                                wave: wave_id.clone(),
                                subs: subs.clone(),
                                due: Instant::now() + delay,
                                delay,
                                generation,
                            },
                        );
                    }
                    s.stats.resyncs += 1;
                    emit_to(
                        &mut s,
                        source,
                        received,
                        |x| subs.contains(&x.id),
                        |sub| Signal::Resync {
                            sub,
                            reason: ResyncReason::FetchFailed,
                        },
                    );
                }
            }
        }
        Inbound::Deleted { wave_id, drop_id } => {
            s.pending_refs.remove(&drop_id);
            let w = wave_id.clone();
            emit(
                &mut s,
                source,
                received,
                |f| f.has_wave(&w) || f.has_activity(&w),
                &Signal::Deleted {
                    wave: wave_id,
                    target: ItemRef::LegacyDrop(drop_id),
                },
            );
        }
        Inbound::Activity {
            wave_id,
            serial_no,
            unread_delta,
            ..
        } => {
            let w = wave_id.clone();
            emit(
                &mut s,
                source,
                received,
                |f| f.has_activity(&w),
                &Signal::Activity {
                    wave: wave_id,
                    event_id: None,
                    legacy_serial: Some(serial_no),
                    unread_delta,
                },
            );
        }
        Inbound::ReadState {
            wave_id,
            latest_read_serial_no,
            version,
        } => {
            let w = wave_id.clone();
            emit(
                &mut s,
                source,
                received,
                |f| f.has_wave(&w) || f.has_activity(&w),
                &Signal::ReadState {
                    wave: wave_id,
                    watermark: latest_read_serial_no,
                    version,
                },
            );
        }
        Inbound::Typing { wave_id } => {
            let w = wave_id.clone();
            emit(
                &mut s,
                source,
                received,
                |f| f.has_wave(&w),
                &Signal::Ephemeral {
                    wave: wave_id,
                    kind: EphemeralKind::Typing,
                    at_ms: now_ms(),
                },
            );
        }
        Inbound::WavesChanged => emit_all(
            &mut s,
            source,
            received,
            |_| true,
            |_| Signal::Wake {
                reason: WakeReason::WavesChanged,
            },
        ),
        Inbound::E2ee(hint) => emit(
            &mut s,
            source,
            received,
            |f| matches!(f, Filter::Inbox(_)),
            &Signal::Wake {
                reason: WakeReason::E2ee(hint),
            },
        ),
        Inbound::ResyncRequired | Inbound::Reconnected => {
            let reason = if matches!(ev, Inbound::Reconnected) {
                ResyncReason::Reconnected
            } else {
                ResyncReason::ServerDroppedFrames
            };
            s.stats.resyncs += 1;
            emit_all(
                &mut s,
                source,
                received,
                |_| true,
                |sub| Signal::Resync { sub, reason },
            );
        }
        Inbound::Other(_) => {}
    }
}

/// The one lookup being retried, on its own thread so that a slow answer
/// does not hold up the socket. Only the pump applies the result, and only
/// if the entry has not changed since.
struct Retry {
    id: String,
    generation: u64,
    result: JoinHandle<Result<DropRecord, ApiError>>,
}

fn retry_reference(
    source: &SourceId,
    rest: &Arc<dyn LegacyRest + Send + Sync>,
    shared: &Mutex<Shared>,
    active: &mut Option<Retry>,
) {
    if active.as_ref().is_some_and(|job| !job.result.is_finished()) {
        return;
    }
    let done = active
        .take()
        .map(|job| (job.id, job.generation, job.result.join()));
    let mut s = lock(shared);
    if let Some((id, generation, result)) = done {
        s.stats.refs_fetched += 1;
        if s.pending_refs
            .get(&id)
            .is_some_and(|p| p.generation == generation)
            && let Some(mut pending) = s.pending_refs.remove(&id)
        {
            match result {
                Ok(Ok(d)) if d.id == id && d.wave_id.eq_ignore_ascii_case(&pending.wave) => {
                    deliver_ref(&mut s, source, Instant::now(), d, &pending.subs);
                }
                Ok(Err(e)) if e.retryable() => {
                    pending.delay = (pending.delay * 2).min(MAX_RETRY_DELAY);
                    pending.due = Instant::now() + pending.delay;
                    s.pending_refs.insert(id, pending);
                }
                _ => {}
            }
        }
    }
    let now = Instant::now();
    if let Some((id, p)) = s
        .pending_refs
        .iter()
        .filter(|(_, p)| p.due <= now)
        .min_by_key(|(_, p)| p.due)
    {
        let id = id.clone();
        let generation = p.generation;
        drop(s);
        let lookup = id.clone();
        let rest = rest.clone();
        if let Ok(result) = std::thread::Builder::new().spawn(move || rest.drop_by_id(&lookup)) {
            *active = Some(Retry {
                id,
                generation,
                result,
            });
        } else {
            lock(shared).pending_refs.remove(&id);
        }
    }
}

fn pump(
    source: &SourceId,
    rest: Arc<dyn LegacyRest + Send + Sync>,
    shared: &Mutex<Shared>,
    commands: &Receiver<Cmd>,
    mut socket: Box<dyn LegacySocket>,
) {
    let mut active = None;
    // The epoch and session of the frames the socket returns now.
    let mut current = (0, 0);
    loop {
        loop {
            match commands.try_recv() {
                Ok(Cmd::Subscribe(w)) => {
                    let _ = socket.subscribe(w.as_deref());
                }
                Ok(Cmd::Typing) => {
                    let _ = socket.send_typing();
                }
                Ok(Cmd::Kill) => socket.kill(),
                Ok(Cmd::Reauthenticate(token, epoch, session)) => {
                    socket.reauthenticate(token);
                    current = (epoch, session);
                }
                Ok(Cmd::Close) | Err(TryRecvError::Disconnected) => {
                    lock(shared).status = LinkStatus::Closed;
                    return;
                }
                Err(TryRecvError::Empty) => break,
            }
        }
        retry_reference(source, &rest, shared, &mut active);
        match socket.next(Duration::from_millis(50)) {
            Ok(Some(ev)) => {
                let received = Instant::now();
                lock(shared).stats.frames += 1;
                handle(source, rest.as_ref(), shared, current, ev, received);
            }
            Ok(None) => {}
            Err(e) => {
                {
                    let mut s = lock(shared);
                    s.status = LinkStatus::Failed(e);
                    s.ws = socket.ws_stats();
                }
                // A refused token: wait for a newer one (or the end).
                loop {
                    match commands.recv() {
                        Ok(Cmd::Reauthenticate(token, epoch, session)) => {
                            socket.reauthenticate(token);
                            current = (epoch, session);
                            lock(shared).status = LinkStatus::Reconnecting;
                            break;
                        }
                        Ok(Cmd::Subscribe(w)) => {
                            let _ = socket.subscribe(w.as_deref());
                        }
                        Ok(Cmd::Typing | Cmd::Kill) => {}
                        Ok(Cmd::Close) | Err(_) => {
                            lock(shared).status = LinkStatus::Closed;
                            return;
                        }
                    }
                }
                continue;
            }
        }
        let mut s = lock(shared);
        s.ws = socket.ws_stats();
        if s.identity.is_none() {
            // The link was not open when the adapter started.
            let identity = socket.identity();
            set_identity(&mut s, identity);
        }
        if !matches!(s.status, LinkStatus::Failed(_) | LinkStatus::Closed) {
            s.status = if socket.is_connected() {
                LinkStatus::Open
            } else {
                LinkStatus::Reconnecting
            };
        }
    }
}

fn device_signature(e: &SignedEvent) -> serde_json::Value {
    serde_json::json!({
        "grant_id": e.auth_ref,
        "seq": e.seq,
        "claimed_time": e.claimed_time,
        "signature": e.signature,
    })
}

fn to_envelopes(mut drops: Vec<DropRecord>) -> Vec<Envelope> {
    drops.sort_by_key(|d| d.serial_no);
    drops
        .into_iter()
        .map(|d| Envelope::Legacy(Box::new(d)))
        .collect()
}

impl Transport for LegacyAdapter {
    fn id(&self) -> SourceId {
        self.id.clone()
    }

    fn caps(&self) -> TransportCaps {
        TransportCaps {
            publish_v1: true,
            publish_v2: false,
            history: true,
            replay: false,
            negentropy: false,
            ephemeral: true,
            private_shards: false,
            activity: true,
            max_live_waves: 1,
        }
    }

    fn status(&self) -> LinkStatus {
        lock(&self.shared).status.clone()
    }

    fn posting_account(&self) -> Option<String> {
        self.rest.posting_account()
    }

    fn session(&self) -> u64 {
        lock(&self.shared).session
    }

    fn publish(&self, e: &SignedEvent) -> Result<PublishAck, TransportError> {
        self.publish_for(self.posting_account().as_deref(), e)
    }

    fn publish_for(
        &self,
        account: Option<&str>,
        e: &SignedEvent,
    ) -> Result<PublishAck, TransportError> {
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
        let body: Option<serde_json::Value> = e
            .body
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|x| TransportError::Decode(format!("body: {x}")))?;
        let target = e.refs.first().map(|r| client_core::api::encode(r));
        let sig = device_signature(e);
        let (method, path, req) = match (e.kind, body, target) {
            (1, Some(mut b), _) => {
                b["device_signature"] = sig;
                ("POST", "/drops".to_string(), b)
            }
            (2, Some(mut b), Some(t)) => {
                b["device_signature"] = sig;
                ("POST", format!("/drops/{t}"), b)
            }
            (3, None, Some(t)) => (
                "DELETE",
                format!("/drops/{t}"),
                serde_json::json!({ "device_signature": sig }),
            ),
            (4, Some(b), Some(t)) => {
                match (b.get("on").and_then(|x| x.as_bool()), b.get("reaction")) {
                    (Some(true), Some(r)) => (
                        "POST",
                        format!("/drops/{t}/reaction"),
                        serde_json::json!({ "reaction": r, "device_signature": sig }),
                    ),
                    (Some(false), _) => (
                        "DELETE",
                        format!("/drops/{t}/reaction"),
                        serde_json::json!({ "device_signature": sig }),
                    ),
                    _ => return Err(TransportError::Decode("reaction body".into())),
                }
            }
            _ => {
                return Err(TransportError::Unsupported(
                    "this event shape on the legacy path",
                ));
            }
        };
        match self.write(account, method, &path, &req) {
            Ok(drop) => Ok(PublishAck {
                event_id: e.id.clone(),
                status: PublishStatus::Accepted,
                receipts: drop
                    .map(|d| Receipt::BridgeAccept {
                        legacy_drop_id: d.id,
                        serial_no: d.serial_no,
                        accepted_at_ms: now_ms(),
                    })
                    .into_iter()
                    .collect(),
            }),
            Err(Ok(mut refused)) => {
                refused.event_id = e.id.clone();
                Ok(refused)
            }
            Err(Err(err)) => Err(err),
        }
    }

    fn subscribe(
        &self,
        filter: Filter,
        since: Option<Cursor>,
        to: Sender<Tagged>,
    ) -> Result<SubId, TransportError> {
        let mut s = lock(&self.shared);
        let open = match &filter {
            Filter::Waves(ws) if ws.len() == 1 => {
                let w = ws[0].to_ascii_lowercase();
                let other = s.subs.iter().any(|x| match &x.filter {
                    Filter::Waves(o) => !o[0].eq_ignore_ascii_case(&w),
                    _ => false,
                });
                if other {
                    return Err(TransportError::Unsupported(
                        "one live wave per legacy app socket",
                    ));
                }
                if let Some(Cursor {
                    at: Position::Serial(serial),
                    ..
                }) = since
                {
                    let h = s.hwm.entry(w.clone()).or_insert(serial);
                    *h = (*h).max(serial);
                }
                Some(ws[0].clone())
            }
            Filter::Waves(_) => {
                return Err(TransportError::Unsupported(
                    "one live wave per legacy app socket",
                ));
            }
            Filter::Activity(_) | Filter::Inbox(_) => None,
            _ => return Err(TransportError::Unsupported("filter on the legacy path")),
        };
        let id = s.next_sub;
        s.next_sub += 1;
        s.subs.push(SubEntry { id, filter, to });
        drop(s);
        if let Some(w) = open {
            self.command(Cmd::Subscribe(Some(w)));
        }
        Ok(id)
    }

    fn unsubscribe(&self, sub: SubId) {
        let mut s = lock(&self.shared);
        s.subs.retain(|x| x.id != sub);
        prune_refs(&mut s);
        let any_wave = s.subs.iter().any(|x| matches!(x.filter, Filter::Waves(_)));
        drop(s);
        if !any_wave {
            self.command(Cmd::Subscribe(None));
        }
    }

    fn history(
        &self,
        wave: &WaveRef,
        page: Keyset,
        limit: u16,
    ) -> Result<Page<Envelope>, TransportError> {
        let limit32 = u32::from(limit.max(1));
        let (api_page, after) = match &page {
            Keyset::Latest => (ApiPage::Newest { limit: limit32 }, false),
            Keyset::After(Position::Serial(s)) => (
                ApiPage::Newer {
                    serial: *s,
                    limit: limit32,
                },
                true,
            ),
            Keyset::Before(Position::Serial(s)) => (
                ApiPage::Older {
                    serial: *s,
                    limit: limit32,
                },
                false,
            ),
            _ => {
                return Err(TransportError::Unsupported(
                    "legacy history pages by serial",
                ));
            }
        };
        let drops = self.rest.wave_drops(wave, api_page).map_err(|e| match e {
            e if e.retryable() => TransportError::Network(e.to_string()),
            e => TransportError::Decode(e.to_string()),
        })?;
        let full = drops.len() >= limit32 as usize;
        let items = to_envelopes(drops);
        let edge = |first: bool| {
            let serials = items.iter().filter_map(|i| match i {
                Envelope::Legacy(d) => Some(d.serial_no),
                Envelope::Event { .. } => None,
            });
            if first { serials.min() } else { serials.max() }
        };
        let next = match (full, after) {
            (false, _) => None,
            (true, true) => edge(false).map(|s| Keyset::After(Position::Serial(s))),
            (true, false) => edge(true).map(|s| Keyset::Before(Position::Serial(s))),
        };
        Ok(Page {
            items,
            next,
            prov: Provenance {
                source: self.id.clone(),
                coverage: None,
            },
        })
    }

    fn fetch(&self, ids: &[ItemRef]) -> Result<Vec<Envelope>, TransportError> {
        let mut out = Vec::new();
        for id in ids {
            match id {
                ItemRef::LegacyDrop(d) => match self.rest.drop_by_id(d) {
                    Ok(drop) => out.push(Envelope::Legacy(Box::new(drop))),
                    Err(ApiError::Http { status: 404, .. }) => {}
                    Err(e) => return Err(TransportError::Network(e.to_string())),
                },
                ItemRef::Event(_) => {
                    return Err(TransportError::Unsupported(
                        "fetch by event id on the legacy path",
                    ));
                }
            }
        }
        Ok(out)
    }

    fn fetch_body(&self, _: &[u8; 32]) -> Result<String, TransportError> {
        Err(TransportError::Unsupported(
            "bodies by hash on the legacy path",
        ))
    }

    fn reconcile(
        &self,
        wave: &WaveRef,
        _: TimeWindow,
        local: &dyn SyncIndex,
    ) -> Result<SyncReport, TransportError> {
        let mut report = SyncReport::default();
        let mut page = match local.legacy_top(wave) {
            Some(s) => Keyset::After(Position::Serial(s)),
            None => Keyset::Latest,
        };
        loop {
            let p = self.history(wave, page, 200)?;
            report.rounds += 1;
            report.fetched.extend(p.items);
            match p.next {
                Some(n) if matches!(n, Keyset::After(_)) && report.rounds < 1000 => page = n,
                _ => break,
            }
        }
        Ok(report)
    }

    fn send_ephemeral(&self, wave: &WaveRef, kind: EphemeralKind) -> Result<(), TransportError> {
        let open = lock(&self.shared)
            .subs
            .iter()
            .any(|x| x.filter.has_wave(wave));
        match (kind, open) {
            (EphemeralKind::Typing, true) => {
                self.command(Cmd::Typing);
                Ok(())
            }
            (EphemeralKind::Typing, false) => {
                Err(TransportError::Unsupported("typing needs the wave open"))
            }
        }
    }
}
