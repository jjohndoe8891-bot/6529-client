//! The delivery data model: what a transport carries and how the core names
//! it, independent of which transport carried it (R16 sections 5 and 12).
//! Version 1 of these shapes; cursors are opaque outside their transport.

use client_core::api::DropRecord;
use client_events::EventId;
use client_events::verify::SignedEvent;
use std::time::Instant;

/// Which transport an item came from: `"legacy:<host>"`, `"relay:<id>"`,
/// `"mock:<name>"`.
pub type SourceId = String;
/// A wave, by today's UUID string. P50's `waveRef` replaces it once spec
/// step 2.1 settles the legacy wave reference (R16 section 5).
pub type WaveRef = String;
/// One subscription on one transport.
pub type SubId = u64;

/// A position in a wave's log, by the kind of log a transport keeps.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Position {
    /// 6529.io's global `serial_no` (legacy transport only).
    Serial(i64),
    /// A relay's receive sequence within one log epoch.
    Rseq { log_epoch: u64, rseq: u64 },
    /// Display order `(t(e), eventId)`: keyset pages and Negentropy.
    Time(u64, EventId),
}

/// Where a subscription resumes. Opaque to the core: it stores what a
/// transport hands out and gives it back, per (source, wave).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Cursor {
    pub source: SourceId,
    pub wave: WaveRef,
    pub at: Position,
}

/// A keyset page request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Keyset {
    Latest,
    /// Items strictly after the position, oldest first.
    After(Position),
    /// Items strictly before the position, newest first.
    Before(Position),
}

/// A time window for reconciliation, epoch milliseconds, inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeWindow {
    pub from_ms: u64,
    pub to_ms: u64,
}

/// An item by identity: an event id, or a legacy drop's server id.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemRef {
    Event(EventId),
    LegacyDrop(String),
}

/// The identity used for dedupe and coverage. A legacy drop version is
/// `(drop id, serial, revision)`: the same content from two sources is one
/// item; an edit is a new one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DedupeKey {
    Event(EventId),
    Legacy {
        drop_id: String,
        serial: i64,
        revision: i64,
    },
}

impl DedupeKey {
    pub fn of_drop(d: &DropRecord) -> DedupeKey {
        DedupeKey::Legacy {
            drop_id: d.id.to_ascii_lowercase(),
            serial: d.serial_no,
            revision: d.updated_at.unwrap_or(d.created_at),
        }
    }
}

/// Where a fact came from (mirrors the frontend R4 `Provenance`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Provenance {
    pub source: SourceId,
    /// Hosts that hold the item, of hosts asked ("hosted by k of n").
    pub coverage: Option<(u8, u8)>,
}

/// A host's receipt for an event (R16 section 6). Clients keep them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Receipt {
    /// A relay's promise to host the event.
    HostAck {
        relay_id: String,
        received_at_ms: u64,
        signature: Vec<u8>,
    },
    /// 6529.io accepted the event as this legacy drop (P50 BR5, proposal).
    BridgeAccept {
        legacy_drop_id: String,
        serial_no: i64,
        accepted_at_ms: u64,
    },
}

/// Something a transport delivers, as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Envelope {
    Event {
        event: Box<SignedEvent>,
        receipts: Vec<Receipt>,
    },
    Legacy(Box<DropRecord>),
}

impl Envelope {
    pub fn key(&self) -> Option<DedupeKey> {
        match self {
            Envelope::Event { event, .. } => {
                client_codec::hex::decode_fixed::<32>(&event.id).map(DedupeKey::Event)
            }
            Envelope::Legacy(d) => Some(DedupeKey::of_drop(d)),
        }
    }
}

/// A page of history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// The request for the next page in the same direction, if any.
    pub next: Option<Keyset>,
    pub prov: Provenance,
}

/// What a client subscribes to (R16 section 4, client-to-relay filters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Filter {
    /// Live events of open or followed waves.
    Waves(Vec<WaveRef>),
    /// Compact activity notices for closed followed waves; empty is all.
    Activity(Vec<WaveRef>),
    /// Whole private shards (`CIPHER` envelopes).
    PrivateShards(Vec<u8>),
    /// Store-and-forward deposits for an inbox address token.
    Inbox(String),
    /// HostAcks and refusals for a device key's own events.
    Receipts(String),
}

impl Filter {
    pub fn wave(w: &str) -> Filter {
        Filter::Waves(vec![w.to_string()])
    }

    /// Whether this filter carries live items of `wave`.
    pub fn has_wave(&self, wave: &str) -> bool {
        matches!(self, Filter::Waves(ws) if ws.iter().any(|w| w.eq_ignore_ascii_case(wave)))
    }

    /// Whether this filter carries activity notices of `wave`.
    pub fn has_activity(&self, wave: &str) -> bool {
        match self {
            Filter::Activity(ws) => {
                ws.is_empty() || ws.iter().any(|w| w.eq_ignore_ascii_case(wave))
            }
            _ => false,
        }
    }
}

/// Which legacy frame produced a legacy drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyFrameKind {
    /// `DROP_UPDATE`.
    Update,
    /// `DROP_UPDATE_REF`, resolved by fetching the drop.
    Ref,
    /// A REST page (history, catch-up, repair).
    Rest,
}

/// Why a gap is suspected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GapHint {
    /// A legacy frame's `prev_serial_no` is above the highest serial this
    /// transport has delivered for the wave (FRAME-CONTRACTS section 6).
    PrevSerial { have: i64, prev: i64, at: i64 },
    /// A relay's receive sequence skipped.
    Rseq {
        log_epoch: u64,
        expected: u64,
        got: u64,
    },
}

/// Why a subscription must catch up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResyncReason {
    /// The link dropped and came back: anything may have been missed.
    Reconnected,
    /// The server dropped frames for this connection (`RESYNC_REQUIRED`).
    ServerDroppedFrames,
    /// The cursor is older than the transport's replay window (CRP `RESYNC`).
    CursorTooOld,
    /// An announced item could not be fetched.
    FetchFailed,
}

/// Ephemeral signals: never stored or synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EphemeralKind {
    Typing,
}

/// Content-free wake-ups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WakeReason {
    /// The profile's wave list changed (`WAVES_CHANGED`).
    WavesChanged,
    /// An E2EE hint: fetch from the orderer or inbox. It names only what
    /// moved (a group, a device), never content.
    E2ee(client_core::transport::E2eeHint),
}

/// One pushed signal, whatever carried it (R16 section 12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signal {
    /// A signed event with its receipts.
    Event {
        event: Box<SignedEvent>,
        receipts: Vec<Receipt>,
        cursor: Option<Cursor>,
        prov: Provenance,
    },
    /// Adapter #1: a drop as 6529.io serves it.
    LegacyDrop {
        drop: Box<DropRecord>,
        frame: LegacyFrameKind,
        cursor: Cursor,
    },
    Activity {
        wave: WaveRef,
        event_id: Option<EventId>,
        legacy_serial: Option<i64>,
        unread_delta: u8,
    },
    Deleted {
        wave: WaveRef,
        target: ItemRef,
    },
    ReadState {
        wave: WaveRef,
        watermark: i64,
        version: i64,
    },
    Ephemeral {
        wave: WaveRef,
        kind: EphemeralKind,
        at_ms: u64,
    },
    Gap {
        wave: WaveRef,
        hint: GapHint,
    },
    Resync {
        sub: SubId,
        reason: ResyncReason,
    },
    Wake {
        reason: WakeReason,
    },
}

/// A signal as delivered to a subscriber: tagged with its source and
/// subscription, and stamped when the transport read it (for latency).
#[derive(Clone, Debug)]
pub struct Tagged {
    pub source: SourceId,
    pub sub: SubId,
    /// The source's account session when it was read
    /// ([`crate::ports::Transport::session`]).
    pub session: u64,
    pub signal: Signal,
    pub received: Instant,
}

/// What a transport can do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransportCaps {
    pub publish_v1: bool,
    pub publish_v2: bool,
    pub history: bool,
    /// `since` replays missed items itself; otherwise the caller catches up
    /// through `history`.
    pub replay: bool,
    pub negentropy: bool,
    pub ephemeral: bool,
    pub private_shards: bool,
    pub activity: bool,
    /// Live wave subscriptions one link can hold at once (0: unlimited).
    pub max_live_waves: usize,
}

/// The state of a transport's link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkStatus {
    Connecting,
    Open,
    /// Lost; reconnecting with backoff.
    Reconnecting,
    /// Will not recover by itself (for example a refused token).
    Failed(String),
    Closed,
}

/// The outcome of a publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStatus {
    Accepted,
    Duplicate,
    Deferred,
    Held,
    Rejected(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishAck {
    pub event_id: String,
    pub status: PublishStatus,
    pub receipts: Vec<Receipt>,
}

/// A transport failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    /// No write was attempted. Wait for the submitting account.
    AccountChanged,
    /// This transport does not do that (see [`TransportCaps`]).
    Unsupported(&'static str),
    /// No answer, or a retryable answer: try again or elsewhere.
    Network(String),
    /// The link is closed or failed for good.
    Closed(String),
    /// An answer this client could not read.
    Decode(String),
}

impl TransportError {
    pub fn retryable(&self) -> bool {
        matches!(self, TransportError::Network(_))
    }
}

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::AccountChanged => write!(f, "posting account changed"),
            TransportError::Unsupported(what) => write!(f, "unsupported: {what}"),
            TransportError::Network(e) => write!(f, "network: {e}"),
            TransportError::Closed(e) => write!(f, "closed: {e}"),
            TransportError::Decode(e) => write!(f, "decode: {e}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// The result of a reconciliation round trip.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Items the source had and the local index lacked, fetched.
    pub fetched: Vec<Envelope>,
    /// Items the local index has and the source lacks.
    pub missing_there: Vec<ItemRef>,
    pub rounds: u32,
}
