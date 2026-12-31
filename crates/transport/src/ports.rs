//! The ports the delivery layer is built on (R16 section 12). Each has one
//! implementation backed by 6529.io today and a peer-to-peer one later, so
//! nothing above them changes when the source does (C9, C63).
//!
//! The ports are blocking, like the rest of the core (one threading model:
//! `ureq` and `tungstenite` are blocking too). Pushed signals go to a
//! channel the caller passes in, so one consumer can wait on every
//! transport at once with no polling.

use crate::model::*;
use client_core::store::StoreError;
use client_events::EventId;
use client_events::revocation::SignedRevocation;
use client_events::verify::{GrantProof, SignedEvent};
use std::sync::mpsc::Sender;

/// A delivery path: today's 6529.io REST and WebSocket (`LegacyAdapter`),
/// a relay (CRP over WSS), or a mock. Object safe.
pub trait Transport: Send + Sync {
    fn id(&self) -> SourceId;
    fn caps(&self) -> TransportCaps;
    fn status(&self) -> LinkStatus;
    /// Publishes a signed event. A refusal is an `Ok` with
    /// [`PublishStatus::Rejected`]; `Err` means the outcome is unknown.
    fn publish(&self, event: &SignedEvent) -> Result<PublishAck, TransportError>;
    /// A relay that relies only on the event signature needs no account.
    fn posting_account(&self) -> Option<String> {
        None
    }
    /// Changes when the source changes accounts, and returns to its value
    /// with the account. A [`Tagged`] signal with another session was read
    /// for another account: discard it.
    fn session(&self) -> u64 {
        0
    }
    /// A session-backed source must bind its write to the queued account.
    fn publish_for(
        &self,
        _account: Option<&str>,
        event: &SignedEvent,
    ) -> Result<PublishAck, TransportError> {
        if self.posting_account().is_some() {
            return Err(TransportError::Unsupported("account-bound publishing"));
        }
        self.publish(event)
    }
    /// Starts a subscription; its signals go to `to`, tagged with the
    /// returned id. `since` is a cursor this transport handed out earlier.
    fn subscribe(
        &self,
        filter: Filter,
        since: Option<Cursor>,
        to: Sender<Tagged>,
    ) -> Result<SubId, TransportError>;
    fn unsubscribe(&self, sub: SubId);
    fn history(
        &self,
        wave: &WaveRef,
        page: Keyset,
        limit: u16,
    ) -> Result<Page<Envelope>, TransportError>;
    fn fetch(&self, ids: &[ItemRef]) -> Result<Vec<Envelope>, TransportError>;
    /// A body by its hash (bodies above the inline limit travel by hash).
    fn fetch_body(&self, body_hash: &[u8; 32]) -> Result<String, TransportError>;
    /// Brings `local` up to date with this source for one wave and window:
    /// Negentropy on relays, a serial catch-up on the legacy path.
    fn reconcile(
        &self,
        wave: &WaveRef,
        window: TimeWindow,
        local: &dyn SyncIndex,
    ) -> Result<SyncReport, TransportError>;
    fn send_ephemeral(&self, wave: &WaveRef, kind: EphemeralKind) -> Result<(), TransportError>;
}

/// What a reconciliation compares against: the local store's index.
pub trait SyncIndex {
    /// The events held for a wave in a window, in `(t, eventId)` order.
    fn events_in(&self, wave: &WaveRef, window: TimeWindow) -> Vec<(u64, EventId)>;
    /// The highest legacy serial held for a wave.
    fn legacy_top(&self, wave: &WaveRef) -> Option<i64>;
}

/// The store, as delivery writes to it. The core lane's store implements
/// it; the UI reads only from the store (WAVES-PLAN section 2).
pub trait EventSink: SyncIndex {
    /// Stores an item; `true` when the store did not hold it before. An
    /// error means it was not saved: the manager tries again.
    fn put(&mut self, item: &Envelope) -> Result<bool, StoreError>;
    /// Applies a deletion. An error means it was not applied.
    fn remove(&mut self, wave: &WaveRef, target: &ItemRef) -> Result<(), StoreError>;
    /// Whether a legacy serial of the wave is held.
    fn holds_legacy_serial(&self, wave: &WaveRef, serial: i64) -> bool;
}

/// A group handle for the orderer: 6529.io's group id today.
pub type GroupHandle = String;

/// The result of submitting an MLS commit to the orderer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryResult {
    Accepted {
        seq: u64,
    },
    /// Another commit won this epoch (`E2EE_EPOCH_STALE`).
    Stale {
        current_epoch: u64,
    },
}

/// One ordered entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub epoch: u64,
    pub seq: u64,
    pub data: Vec<u8>,
}

/// A failure of the orderer or inbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortError(pub String);

/// MLS ordering: 6529.io now (D109), the chain later (NC13), switched per
/// group at an epoch boundary. The first valid commit for an epoch wins.
pub trait Orderer: Send + Sync {
    fn submit_entry(
        &self,
        group: &GroupHandle,
        epoch: u64,
        wrapped: &[u8],
        commit_key_sig: &[u8],
    ) -> Result<EntryResult, PortError>;
    fn entries(&self, group: &GroupHandle, since_epoch: u64) -> Result<Vec<Entry>, PortError>;
}

/// A proof-of-work stamp for anonymous requests (P33 section 6.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowStamp(pub Vec<u8>);

/// Store-and-forward: Welcomes, KeyPackage claims, admission requests.
/// 6529.io today; inbox providers later (P33 section 8.3).
pub trait Inbox: Send + Sync {
    fn deposit(
        &self,
        address: &str,
        sealed: &[u8],
        stamp: Option<PowStamp>,
    ) -> Result<(), PortError>;
    fn fetch(
        &self,
        address: &str,
        challenge_sig: &[u8],
        since: Option<Cursor>,
    ) -> Result<Vec<Vec<u8>>, PortError>;
    fn claim_key_package(&self, device: &str, stamp: PowStamp) -> Result<Vec<u8>, PortError>;
}

/// A finalized anchor: a native height once the chain runs; 0 for v1.
pub type Anchor = u64;

/// Rights tiers for quotas (P33 section 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    None,
    T0,
    T1,
    T2,
}

/// A wave's signed policy at an anchor (P51 section 3, NC1): who may post,
/// and the quota settings. Opaque until those records exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WavePolicyView {
    pub wave: WaveRef,
    pub anchor: Anchor,
    pub record: serde_json::Value,
}

/// The inputs to `check()` beyond the event: finalized anchors, grants and
/// revocations, signed wave records. In M1 6529.io's acceptance stands in
/// for rights (R16 section 6, step 6).
pub trait RightsSource: Send + Sync {
    fn finalized_head(&self) -> Anchor;
    /// The grant proof an event's `authRef` names, if known.
    fn grant(&self, auth_ref: &str) -> Option<GrantProof>;
    /// The `p2pSeqCutoff` of a revoked device key, if revoked.
    fn revocation_cutoff(&self, device_key: &str) -> Option<u64>;
    fn wave_policy_at(&self, wave: &WaveRef, anchor: Anchor) -> Option<WavePolicyView>;
    fn tier_at(&self, wave: &WaveRef, principal: &str, anchor: Anchor) -> Tier;
    /// A verified revocation of the grant `auth_ref` names, if one is known.
    fn revocation(&self, auth_ref: &str) -> Option<SignedRevocation> {
        let _ = auth_ref;
        None
    }
}

/// A [`RightsSource`] over a fixed set of grants: for tests, and for the
/// legacy path, where 6529.io's acceptance stands in for rights.
#[derive(Clone, Debug, Default)]
pub struct StaticRights {
    pub grants: Vec<GrantProof>,
}

impl RightsSource for StaticRights {
    fn finalized_head(&self) -> Anchor {
        0
    }
    fn grant(&self, auth_ref: &str) -> Option<GrantProof> {
        self.grants
            .iter()
            .find(|g| g.id.eq_ignore_ascii_case(auth_ref))
            .cloned()
    }
    fn revocation_cutoff(&self, _: &str) -> Option<u64> {
        None
    }
    fn wave_policy_at(&self, _: &WaveRef, _: Anchor) -> Option<WavePolicyView> {
        None
    }
    fn tier_at(&self, _: &WaveRef, _: &str, _: Anchor) -> Tier {
        Tier::T0
    }
}
