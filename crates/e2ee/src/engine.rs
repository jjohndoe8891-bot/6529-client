//! The engine (contract section 12, the web's `lib/e2ee/engine/index.ts`
//! and `context.ts`): one instance per profile, framework-agnostic.
//!
//! The web engine runs its work on a promise queue with timers and
//! background tasks. Here the engine is synchronous and single-owner
//! (`&mut self` is the queue): the host calls [`Engine::sync`] and the
//! maintenance entry points on its own schedule (wake events, polling, the
//! 8.4 random delays). Every rule about state is the web's.

use crate::api::{ApiDevice, E2eeApi};
use crate::directory::DeviceDirectory;
use crate::error::{E2eeError, Result};
use crate::mls::MlsClient;
use crate::payload::PayloadBody;
use crate::records::SuiteMove;
use crate::records::{
    DeviceGrant, Platform, StoredDevice, StoredGroup, StoredMessage, StoredOutboxItem,
};
use crate::store::{Batch, E2eeStore, StoreError};
use crate::types::EngineStatus;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::Zeroizing;

/// The store's record of a suite move (`suite`).
pub(crate) const SUITE_MOVE: &str = "suite-move";

pub const DAY_MS: i64 = 86_400_000;

/// Who this engine is for.
#[derive(Clone, Debug)]
pub struct EngineOptions {
    pub profile_id: String,
    /// The profile's connected wallet, lowercase `0x` hex.
    pub wallet: String,
    pub platform: Platform,
    /// Name for a new device, e.g. "6529 Desktop on Windows".
    pub device_label: String,
    /// The suite this host enrolls on and makes groups on (D172): pass
    /// `records::E2EE_CIPHERSUITE`. A stored device whose grant does not
    /// admit it moves over, keeping its history (`suite`).
    pub ciphersuite: u16,
}

/// A combined grant the wallet signed for this device's MLS key (the app
/// grant's encrypted-messages half), already stored with the server's grant
/// registry (`POST /device-grants`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedGrant {
    pub grant_id: String,
    pub wallet_signature: String,
    pub grant: DeviceGrant,
}

/// The wallet side of enrollment. The host asks its signer for one app
/// grant naming `mls_device_key` (and the signer's own signing key) and
/// registers it; that one signature enrolls the device (the web's NC8
/// combined grant). `ciphersuites` is the set to grant: exactly {0x004F}
/// asks for a version-1 grant, anything else for a version-2 grant on that
/// set (D172). An error means the user or the signer refused.
pub trait GrantProvider: Send {
    fn grant_mls_key(
        &mut self,
        mls_device_key: &str,
        ciphersuites: &[u16],
    ) -> std::result::Result<IssuedGrant, String>;
}

/// A device of this profile as the UI lists it (`E2eeDeviceInfo`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub device_key: String,
    pub label: String,
    pub platform: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    /// Milliseconds.
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub linked_author_proof: bool,
    pub is_this_device: bool,
    pub verified: bool,
}

/// A member's device that is not added automatically (`E2eeUntrustedDevice`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UntrustedDevice {
    pub profile_id: String,
    pub device_key: String,
    pub wallet: String,
    /// `new-wallet` or `unverified`.
    pub reason: &'static str,
}

/// One conversation in memory: its record, the messages touched since the
/// last checkpoint, and its outbox (the web's `GroupRuntime`).
#[derive(Clone, Debug)]
pub struct GroupRuntime {
    pub record: StoredGroup,
    /// Messages loaded or changed this session, by id.
    pub messages: BTreeMap<String, StoredMessage>,
    pub dirty: BTreeSet<String>,
    pub deleted: BTreeSet<String>,
    pub outbox: BTreeMap<String, StoredOutboxItem>,
    /// Outbox items the log showed sent (deleted at the next checkpoint).
    pub outbox_done: BTreeSet<String>,
    pub stall_since: Option<i64>,
    /// When sending started failing, kept across flushes, commit passes and
    /// scheduled retries until a send step ends any other way or the outbox
    /// is empty (the web's `sendFailingSince`). While it is set, commit
    /// passes keep the stall it owns and the conversation stays delayed.
    pub send_failing_since: Option<i64>,
}

impl GroupRuntime {
    pub fn new(record: StoredGroup) -> GroupRuntime {
        GroupRuntime {
            record,
            messages: BTreeMap::new(),
            dirty: BTreeSet::new(),
            deleted: BTreeSet::new(),
            outbox: BTreeMap::new(),
            outbox_done: BTreeSet::new(),
            stall_since: None,
            send_failing_since: None,
        }
    }

    pub fn put_message(&mut self, m: StoredMessage) {
        self.dirty.insert(m.id.clone());
        self.deleted.remove(&m.id);
        self.messages.insert(m.id.clone(), m);
    }
}

/// What a checkpoint writes besides the given groups.
#[derive(Debug, Default)]
pub struct Extra {
    pub device: bool,
    pub outbox: Vec<StoredOutboxItem>,
    pub delete_outbox: Vec<String>,
    pub delete_groups: Vec<String>,
    /// Nothing MLS-related changed: skip exporting the device state.
    pub skip_wasm: bool,
}

impl Extra {
    pub fn device() -> Extra {
        Extra {
            device: true,
            ..Extra::default()
        }
    }

    pub fn device_only() -> Extra {
        Extra {
            device: true,
            skip_wasm: true,
            ..Extra::default()
        }
    }

    pub fn skip_wasm() -> Extra {
        Extra {
            skip_wasm: true,
            ..Extra::default()
        }
    }
}

type Clock = Box<dyn Fn() -> i64 + Send>;
type Random = Box<dyn FnMut() -> f64 + Send>;
type Blocked = Box<dyn Fn(&str) -> bool + Send>;
type Sleep = Box<dyn FnMut(u64) + Send>;

/// What the engine needs from its host.
pub struct EngineDeps {
    pub api: Box<dyn E2eeApi>,
    pub store: E2eeStore,
    pub grants: Box<dyn GrantProvider>,
    /// Unix milliseconds.
    pub now: Clock,
    /// Uniform `[0, 1)` for the 8.4 and 8.5 random delays and backoff.
    pub random: Random,
    /// Clients refuse Welcomes whose inviter they blocked (7.1).
    pub is_blocked: Option<Blocked>,
    /// Waits between retries (milliseconds); tests advance a virtual clock.
    pub sleep: Sleep,
}

impl fmt::Debug for EngineDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineDeps").finish_non_exhaustive()
    }
}

/// The E2EE engine of one profile.
pub struct Engine {
    pub(crate) opts: EngineOptions,
    pub(crate) api: Box<dyn E2eeApi>,
    pub(crate) store: E2eeStore,
    pub(crate) grants: Box<dyn GrantProvider>,
    now_fn: Clock,
    random_fn: Random,
    sleep_fn: Sleep,
    pub(crate) is_blocked: Option<Blocked>,
    pub(crate) status: EngineStatus,
    pub(crate) error: Option<String>,
    pub(crate) mls: Option<MlsClient>,
    pub(crate) device: Option<StoredDevice>,
    /// The device state as of the last checkpoint (the rollback target).
    pub(crate) last_state: Option<Zeroizing<Vec<u8>>>,
    /// The persisted state version this engine last loaded or wrote; every
    /// write is a compare-and-swap on it.
    pub(crate) state_version: u64,
    pub(crate) disposed: bool,
    pub(crate) directory: DeviceDirectory,
    pub(crate) groups: BTreeMap<String, GroupRuntime>,
    pub(crate) devices: Vec<DeviceInfo>,
    pub(crate) this_device: Option<DeviceInfo>,
    pub(crate) attachments_enabled: bool,
    pub(crate) last_me_at: i64,
    pub(crate) untrusted: BTreeMap<String, Vec<UntrustedDevice>>,
    /// Scheduled work by name (`adds:<g>`, `roster:<g>`, `retry:<g>`, and
    /// for live hosts `sync:<g>`, `maintain:<g>`, `inbox`, `poll`) and its
    /// due time: the web's timers, run by `run_due`.
    pub(crate) timers: BTreeMap<String, i64>,
    pub(crate) maintained_at: BTreeMap<String, i64>,
    /// Groups where one of this profile's new devices had no KeyPackage
    /// to claim yet, and how often the add was retried.
    pub(crate) own_adds_waiting: BTreeMap<String, u32>,
    pub(crate) last_full_sync_at: i64,
    /// Wake hints, polling and the open conversation (`live`).
    pub(crate) live: crate::live::LiveState,
}

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Engine")
            .field("profile_id", &self.opts.profile_id)
            .field("status", &self.status)
            .field("groups", &self.groups.len())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// Creates the engine and loads local state (the web's
    /// `createE2eeEngine`): `ready` when a registered device is stored,
    /// otherwise `needs-enrollment`.
    pub fn open(opts: EngineOptions, deps: EngineDeps) -> Engine {
        let mut engine = Engine {
            opts: EngineOptions {
                wallet: opts.wallet.to_ascii_lowercase(),
                ..opts
            },
            api: deps.api,
            store: deps.store,
            grants: deps.grants,
            now_fn: deps.now,
            random_fn: deps.random,
            sleep_fn: deps.sleep,
            is_blocked: deps.is_blocked,
            status: EngineStatus::Loading,
            error: None,
            mls: None,
            device: None,
            last_state: None,
            state_version: 0,
            disposed: false,
            directory: DeviceDirectory::default(),
            groups: BTreeMap::new(),
            devices: vec![],
            this_device: None,
            attachments_enabled: false,
            last_me_at: 0,
            untrusted: BTreeMap::new(),
            timers: BTreeMap::new(),
            maintained_at: BTreeMap::new(),
            own_adds_waiting: BTreeMap::new(),
            last_full_sync_at: 0,
            live: crate::live::LiveState::default(),
        };
        engine.init();
        engine
    }

    fn init(&mut self) {
        let result = (|| -> Result<bool> {
            // Read the version before the state: a writer in between makes
            // this engine the stale one, and its first write is refused.
            self.state_version = self.store.state_version()?;
            self.restore()
        })();
        match result {
            Ok(true) => self.set_status(EngineStatus::Ready, None),
            Ok(false) => self.set_status(EngineStatus::NeedsEnrollment, None),
            Err(e) => self.set_status(EngineStatus::Error, Some(e.message())),
        }
    }

    // -- state -----------------------------------------------------------------

    pub fn status(&self) -> EngineStatus {
        self.status
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn profile_id(&self) -> &str {
        &self.opts.profile_id
    }

    pub fn this_device(&self) -> Option<&DeviceInfo> {
        self.this_device.as_ref()
    }

    pub fn devices(&self) -> &[DeviceInfo] {
        &self.devices
    }

    /// This device's MLS key, once enrolled.
    pub fn device_key(&self) -> Option<&str> {
        self.device.as_ref().map(|d| d.device_key.as_str())
    }

    /// Whether the server accepts encrypted attachments.
    pub fn attachments_enabled(&self) -> bool {
        self.attachments_enabled
    }

    /// Members' devices waiting for "Add device" or "Ignore", by profile.
    pub fn untrusted_devices(&self) -> Vec<UntrustedDevice> {
        self.untrusted.values().flatten().cloned().collect()
    }

    pub(crate) fn now(&self) -> i64 {
        (self.now_fn)()
    }

    pub(crate) fn random(&mut self) -> f64 {
        (self.random_fn)()
    }

    pub(crate) fn sleep(&mut self, ms: u64) {
        (self.sleep_fn)(ms)
    }

    pub(crate) fn set_status(&mut self, status: EngineStatus, error: Option<String>) {
        self.status = status;
        self.error = error;
    }

    pub(crate) fn require_ready(&self) -> Result<()> {
        if self.disposed {
            return Err(E2eeError::code("E2EE_DISPOSED"));
        }
        if self.status != EngineStatus::Ready || self.mls.is_none() {
            return Err(E2eeError::code("E2EE_NOT_READY"));
        }
        Ok(())
    }

    pub(crate) fn mls(&mut self) -> Result<&mut MlsClient> {
        if self.disposed {
            return Err(E2eeError::code("E2EE_DISPOSED"));
        }
        self.mls.as_mut().ok_or(E2eeError::code("E2EE_NOT_READY"))
    }

    /// This registered device's key (`ownDeviceKey`).
    pub(crate) fn own_key(&self) -> Result<String> {
        match &self.device {
            Some(d) if d.registered && !self.disposed => Ok(d.device_key.clone()),
            _ if self.disposed => Err(E2eeError::code("E2EE_DISPOSED")),
            _ => Err(E2eeError::code("E2EE_NOT_READY")),
        }
    }

    /// Stops this engine (the host drops it afterwards).
    pub fn dispose(&mut self) {
        self.disposed = true;
        self.mls = None;
        self.live.background = false;
        self.timers.clear();
    }

    // -- persistence -----------------------------------------------------------

    /// Runs one compare-and-swap write; a conflict means another engine owns
    /// newer state, so this one stops instead of writing anything else.
    fn persist(&mut self, mut batch: Batch) -> Result<()> {
        if self.disposed {
            return Err(E2eeError::code("E2EE_DISPOSED"));
        }
        batch.expected_version = Some(self.state_version);
        match self.store.write_batch(&batch) {
            Ok(()) => {
                self.state_version += 1;
                Ok(())
            }
            Err(StoreError::Conflict) => {
                self.disposed = true;
                self.set_status(EngineStatus::Error, Some("E2EE_STATE_CONFLICT".into()));
                Err(E2eeError::Store(StoreError::Conflict))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Persists the device state together with the given groups and their
    /// changed messages in one atomic write: before submitting anything the
    /// device produced (8.7), and after processing log items.
    pub(crate) fn checkpoint(
        &mut self,
        groups: &mut [&mut GroupRuntime],
        extra: Extra,
    ) -> Result<()> {
        let state = match (&self.mls, extra.skip_wasm) {
            (Some(m), false) => Some(m.export_state()?),
            _ => None,
        };
        let mut batch = Batch {
            device: if extra.device {
                self.device.clone()
            } else {
                None
            },
            wasm_state: state.clone(),
            outbox: extra.outbox,
            delete_outbox: extra.delete_outbox,
            delete_groups: extra.delete_groups,
            ..Batch::default()
        };
        for rt in groups.iter() {
            // A confirmed deletion cannot be refused later. Retain ordering
            // metadata for late log pages, but never persist a rollback copy
            // of the deleted content, or the text of an own edit of it, while
            // waiting for the log to catch up.
            let mut record = rt.record.clone();
            let deleted: BTreeSet<String> = record
                .sent_changes
                .values()
                .filter_map(|p| match &p.body {
                    PayloadBody::Del { target } => Some(target.clone()),
                    _ => None,
                })
                .chain(
                    record
                        .settled
                        .iter()
                        .filter(|(_, m)| m.deleted)
                        .map(|(id, _)| id.clone()),
                )
                .collect();
            for payload in record.sent_changes.values_mut() {
                if let PayloadBody::Edit {
                    target,
                    text,
                    mentions,
                } = &mut payload.body
                    && deleted.contains(target)
                {
                    text.clear();
                    mentions.clear();
                }
            }
            for target in &deleted {
                if let Some(m) = record.settled.get_mut(target) {
                    m.text.clear();
                    m.mentions.clear();
                    m.attachments.clear();
                    m.latest_edit = None;
                    m.body = None;
                    m.sig = None;
                    m.imported = None;
                }
            }
            batch.groups.push(record);
            batch.delete_outbox.extend(rt.outbox_done.iter().cloned());
            for id in &rt.dirty {
                if let Some(m) = rt.messages.get(id) {
                    batch.messages.push(m.clone());
                }
            }
            for id in &rt.deleted {
                batch
                    .delete_messages
                    .push((rt.record.g.clone(), id.clone()));
            }
        }
        self.persist(batch)?;
        if let Some(s) = state {
            self.last_state = Some(s);
        }
        for rt in groups.iter_mut() {
            rt.dirty.clear();
            rt.deleted.clear();
            rt.outbox_done.clear();
        }
        Ok(())
    }

    /// Clears this profile's local state under the engine's state version.
    pub(crate) fn clear_stored_state(&mut self) -> Result<()> {
        if self.disposed {
            return Err(E2eeError::code("E2EE_DISPOSED"));
        }
        match self.store.clear_profile(Some(self.state_version)) {
            Ok(()) => {
                self.state_version += 1;
                Ok(())
            }
            Err(StoreError::Conflict) => {
                self.disposed = true;
                Err(E2eeError::Store(StoreError::Conflict))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Restores the device state and group records of the last checkpoint
    /// after a failure in the middle of processing (consumed ratchet secrets
    /// come back). `taken` is a group the caller holds outside the map.
    pub(crate) fn rollback(&mut self, taken: Option<&mut GroupRuntime>) -> Result<()> {
        let Some(state) = self.last_state.clone() else {
            return Ok(());
        };
        if self.disposed {
            return Ok(());
        }
        self.mls = Some(MlsClient::load(&state)?);
        let outbox = self.store.outbox()?;
        let mut stored: BTreeMap<String, StoredGroup> = self
            .store
            .groups()?
            .into_iter()
            .map(|g| (g.g.clone(), g))
            .collect();
        let reset = |rt: &mut GroupRuntime, record: StoredGroup| {
            rt.record = record;
            rt.messages.clear();
            rt.dirty.clear();
            rt.deleted.clear();
            // Its confirmation was undone too: the queued message stays.
            rt.outbox_done.clear();
            rt.outbox = outbox
                .iter()
                .filter(|o| o.g == rt.record.g)
                .map(|o| (o.id.clone(), o.clone()))
                .collect();
        };
        if let Some(rt) = taken
            && let Some(record) = stored.remove(&rt.record.g)
        {
            reset(rt, record);
        }
        for (g, rt) in self.groups.iter_mut() {
            if let Some(record) = stored.remove(g) {
                reset(rt, record);
            }
        }
        Ok(())
    }

    /// Runs `f` on one group taken out of the map, and always puts it back.
    pub(crate) fn with_group<T>(
        &mut self,
        g: &str,
        f: impl FnOnce(&mut Engine, &mut GroupRuntime) -> Result<T>,
    ) -> Result<T> {
        let key = g.to_ascii_lowercase();
        let Some(mut rt) = self.groups.remove(&key) else {
            return Err(E2eeError::code("E2EE_NO_CONVERSATION"));
        };
        let out = f(self, &mut rt);
        self.groups.insert(key, rt);
        out
    }

    /// Loads the stored groups and their outbox into memory.
    pub(crate) fn load_groups(&mut self) -> Result<()> {
        let outbox = self.store.outbox()?;
        let records = self.store.groups()?;
        self.groups.clear();
        for record in records {
            let mut rt = GroupRuntime::new(record);
            for item in outbox.iter().filter(|o| o.g == rt.record.g) {
                if let Some(m) = self.store.message(&rt.record.g, &item.id)? {
                    rt.messages.insert(m.id.clone(), m);
                }
                rt.outbox.insert(item.id.clone(), item.clone());
            }
            self.groups.insert(rt.record.g.clone(), rt);
        }
        Ok(())
    }

    /// After a suite move, until enrollment completes (with no device yet,
    /// or a new one signed but not yet registered), the kept history stays
    /// readable.
    fn load_kept_history(&mut self) -> Result<()> {
        if self.store.get_aux::<SuiteMove>(SUITE_MOVE)?.is_some() {
            self.load_groups()?;
        }
        Ok(())
    }

    /// Loads an enrolled device from storage; false when enrollment is
    /// needed.
    fn restore(&mut self) -> Result<bool> {
        let enrolled = self
            .load_current_suite_device()?
            .filter(|d| d.registered && d.provisioned);
        let Some(device) = enrolled else {
            self.load_kept_history()?;
            return Ok(false);
        };
        let Some(state) = self.store.wasm_state()? else {
            self.load_kept_history()?;
            return Ok(false);
        };
        let mls = MlsClient::load(&state)?;
        if mls.device_key() != device.device_key {
            return Err(E2eeError::code("E2EE_DEVICE_MISMATCH"));
        }
        self.mls = Some(mls);
        self.last_state = Some(state);
        self.device = Some(device);
        self.load_groups()?;
        Ok(true)
    }

    /// The pinned-wallet view of the current trust record, for the
    /// directory's revocation checks (owned, so it borrows nothing).
    pub(crate) fn pinned_view(&self) -> impl Fn(&str, &str) -> Option<bool> + use<> {
        let trust = self.device.as_ref().and_then(|d| d.trust.clone());
        let own_profile = self.opts.profile_id.clone();
        let own_wallet = self.device.as_ref().map(|d| d.wallet.to_ascii_lowercase());
        move |profile_id: &str, wallet: &str| {
            let w = wallet.to_ascii_lowercase();
            if profile_id == own_profile && own_wallet.as_deref() == Some(w.as_str()) {
                return Some(true);
            }
            let pins = trust.as_ref().and_then(|t| t.wallets.get(profile_id));
            match pins {
                Some(p) if !p.is_empty() => Some(p.contains(&w)),
                _ => None,
            }
        }
    }

    /// A device record, through the directory's cache.
    pub(crate) fn get_device(&mut self, device_key: &str) -> Result<Option<ApiDevice>> {
        let now = self.now();
        self.directory.get_device(&*self.api, device_key, now, None)
    }

    /// The profile of a leaf from the directory (best effort).
    pub(crate) fn profile_of_leaf(&mut self, device_key: &str) -> Option<String> {
        if let Some(p) = self.directory.profile_of(device_key) {
            return Some(p);
        }
        self.get_device(device_key)
            .ok()
            .flatten()
            .map(|r| r.profile_id)
    }
}
