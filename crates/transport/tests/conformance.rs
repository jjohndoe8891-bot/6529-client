//! The conformance suite on two offline harnesses:
//!
//! - two mock CRP relays carrying real signed events (verified by the
//!   manager through `client-events`);
//! - the `LegacyAdapter` itself, on a fake 6529.io that speaks the live frame
//!   contracts (`DROP_UPDATE` with `prev_serial_no`, reconnects, REST pages
//!   by serial), with two app sockets.
//!
//! The same suite runs against staging with `c6529 transport-conformance`.

use client_codec::{cjson, eth, event, grant, hex};
use client_core::api::{Api, ApiError, DropRecord, Nonce, Page as ApiPage, Session};
use client_core::session::identity_key;
use client_core::store::StoreError;
use client_core::transport::{Inbound, Transport as FrameSource};
use client_events::verify::{GrantProof, SignedEvent};
use client_transport::conformance::{self, Harness, Outcome};
use client_transport::legacy::{LegacyAdapter, LegacyRest, LegacySocket};
use client_transport::manager::{Delivery, DeliveryManager};
use client_transport::mock::MockRelay;
use client_transport::model::*;
use client_transport::ports::{EventSink, RightsSource, StaticRights, SyncIndex, Transport};
use client_transport::sink::MemorySink;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WAVE: &str = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";

/// A fresh random key for one test run: these tests need no fixed vectors.
fn fresh_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).expect("OS randomness");
    k
}

/// Signs v1 POST events with throwaway keys, as a device would.
struct Device {
    grant: GrantProof,
    device: SigningKey,
    author: [u8; 20],
    seq: AtomicU64,
}

impl Device {
    fn new() -> Device {
        let wallet = k256::ecdsa::SigningKey::from_slice(&fresh_key()).unwrap();
        let author = eth::address_of(wallet.verifying_key());
        let device = SigningKey::from_bytes(&fresh_key());
        // App grants expire on a minute boundary.
        let minute = (now_ms() / 60_000) as i64 * 60;
        let app = grant::AppGrant {
            version: 1,
            wallet: author,
            device_key: device.verifying_key().to_bytes(),
            scopes: grant::DEFAULT_SCOPES.map(String::from).to_vec(),
            mls: None,
            issued_at_seconds: minute - 60,
            expires_at_seconds: minute + 86_400,
            origin: "6529 Desktop".into(),
        };
        let (sig, recid) = wallet.sign_prehash_recoverable(&app.digest());
        let mut sig65 = sig.to_bytes().to_vec();
        sig65.push(27 + recid.to_byte());
        Device {
            grant: GrantProof {
                id: hex::encode_0x(&app.digest()),
                message: app.message_text(),
                wallet_signature: hex::encode_0x(&sig65),
                chain_id: 1,
                wallet: eth::lower(&author),
                device_key: hex::encode_0x(&app.device_key),
                scopes: app.scopes.clone(),
                domain: "6529 Desktop".into(),
                expires_at: app.expires_at_seconds * 1000,
                revoked_at: None,
            },
            device,
            author,
            seq: AtomicU64::new(now_ms()),
        }
    }

    fn post(&self, text: &str) -> SignedEvent {
        let body = serde_json::json!({"wave_id": WAVE, "title": null, "drop_type": "CHAT",
            "parts": [{"content": text, "media": [], "quoted_drop": null}],
            "referenced_nfts": [], "mentioned_users": [], "metadata": [], "signature": null});
        let canonical = cjson::canonical_serde(&body, cjson::Mode::Js).unwrap();
        let (body_hash, body_size) = event::body_commitment(Some(&canonical));
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let fields = event::Fields {
            kind: 1,
            kind_version: 1,
            wave: WAVE.into(),
            author: self.author,
            key_type: 2,
            device_key: self.device.verifying_key().to_bytes(),
            auth_ref: hex::decode_fixed::<32>(&self.grant.id).unwrap(),
            seq,
            anchor: 0,
            claimed_time: seq,
            refs: vec![],
            body_hash,
            body_size,
        };
        let id = fields.event_id();
        SignedEvent {
            id: hex::encode_0x(&id),
            kind: 1,
            kind_version: 1,
            wave: WAVE.into(),
            author: eth::lower(&self.author),
            key_type: 2,
            device_key: hex::encode_0x(&fields.device_key),
            auth_ref: self.grant.id.clone(),
            seq,
            anchor: 0,
            claimed_time: seq,
            refs: vec![],
            body: Some(canonical),
            body_hash: hex::encode_0x(&body_hash),
            body_size,
            signature: hex::encode_0x(&self.device.sign(&id).to_bytes()),
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn key_of(e: &SignedEvent) -> DedupeKey {
    DedupeKey::Event(hex::decode_fixed::<32>(&e.id).unwrap())
}

fn print(name: &str, results: &[conformance::CaseResult]) {
    for r in results {
        println!("{name} {:<7} {:?} {}", r.name, r.outcome, r.detail);
    }
}

// ---------------------------------------------------------------- mock relays

struct MockHarness {
    relays: Vec<MockRelay>,
    device: Device,
    n: usize,
}

impl Harness for MockHarness {
    fn sources(&self) -> Vec<Arc<dyn Transport>> {
        self.relays
            .iter()
            .map(|r| Arc::new(r.clone()) as Arc<dyn Transport>)
            .collect()
    }
    fn rights(&self) -> Option<Arc<dyn RightsSource>> {
        Some(Arc::new(StaticRights {
            grants: vec![self.device.grant.clone()],
        }))
    }
    fn wave(&self) -> WaveRef {
        WAVE.into()
    }
    fn write(&mut self, n: usize) -> Result<Vec<(DedupeKey, Instant)>, String> {
        let mut out = Vec::new();
        for _ in 0..n {
            self.n += 1;
            let e = self.device.post(&format!("mock {}", self.n));
            let at = Instant::now();
            // The bridge feeds both relays.
            for r in &self.relays {
                r.ingest(e.clone(), Vec::new());
            }
            out.push((key_of(&e), at));
        }
        Ok(out)
    }
    fn lose_next(&mut self, i: usize, n: usize) -> bool {
        self.relays[i].lose_next(n);
        true
    }
    fn break_link(&mut self, i: usize) -> bool {
        self.relays[i].break_link();
        true
    }
    fn fail_publishes(&mut self, i: usize, n: usize) -> bool {
        self.relays[i].fail_next_publishes(n);
        true
    }
    fn signed_event(&mut self) -> Option<(SignedEvent, Option<DedupeKey>)> {
        self.n += 1;
        let e = self.device.post(&format!("published {}", self.n));
        let k = key_of(&e);
        Some((e, Some(k)))
    }
    fn patience(&self) -> Duration {
        Duration::from_secs(2)
    }
}

#[test]
fn mock_relays_pass_the_suite() {
    let mut h = MockHarness {
        relays: vec![MockRelay::new("a"), MockRelay::new("b")],
        device: Device::new(),
        n: 0,
    };
    let (results, sink) = conformance::run(&mut h, MemorySink::default(), 20);
    print("mock", &results);
    for r in &results {
        assert_eq!(r.outcome, Outcome::Pass, "{}: {}", r.name, r.detail);
    }
    // 20 + 6 + 5 + 4 writes and 1 publish, each stored once.
    assert_eq!(sink.event_count(WAVE), 36);
}

/// A hosted source with one drop, and a relay holding an event it lacks.
fn hosted_and_relay() -> (
    LegacyHarness,
    MockRelay,
    Device,
    client_transport::manager::DeliveryManager<MemorySink>,
) {
    let h = LegacyHarness::new();
    h.api.0.lock().unwrap().create("on the service");
    let relay = MockRelay::new("relay");
    let device = Device::new();
    relay.ingest(device.post("only on the relay"), Vec::new());
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let m = client_transport::manager::DeliveryManager::new(
        vec![
            h.adapters[0].clone() as Arc<dyn Transport>,
            Arc::new(relay.clone()),
        ],
        Some(rights),
        MemorySink::default(),
    );
    (h, relay, device, m)
}

#[test]
fn a_relay_opened_after_the_service_brings_its_history() {
    let (_h, _relay, _device, mut m) = hosted_and_relay();
    m.follow(WAVE).unwrap();
    let _ = m.poll(Duration::from_millis(200));
    assert_eq!(m.sink.legacy_count(WAVE), 1);
    assert_eq!(m.sink.event_count(WAVE), 1);
}

#[test]
fn a_relay_with_its_own_cursor_replays_without_a_history_request() {
    use client_transport::manager::Delivery;
    let (_h, relay, device, mut m) = hosted_and_relay();
    m.follow(WAVE).unwrap();
    relay.ingest(device.post("live"), Vec::new());
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && m.sink.event_count(WAVE) < 2 {
        let _ = m.poll(Duration::from_millis(50));
    }
    let cursor = m.cursor(&relay.id(), WAVE).cloned();
    assert!(cursor.is_some());
    m.unfollow(WAVE);
    relay.ingest(device.post("while closed"), Vec::new());
    let opened = m.follow(WAVE).unwrap();
    assert!(
        !opened
            .iter()
            .any(|d| matches!(d, Delivery::Repaired { source, .. } | Delivery::Duplicate { source, .. } if *source == relay.id())),
        "{opened:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && m.sink.event_count(WAVE) < 3 {
        let _ = m.poll(Duration::from_millis(50));
    }
    assert_eq!(m.sink.event_count(WAVE), 3);
}

#[test]
fn a_forged_event_is_not_stored() {
    let relay = MockRelay::new("a");
    let device = Device::new();
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let mut m = client_transport::manager::DeliveryManager::new(
        vec![Arc::new(relay.clone()) as Arc<dyn Transport>],
        Some(rights),
        MemorySink::default(),
    );
    m.follow(WAVE).unwrap();
    let mut forged = device.post("real");
    forged.body = Some(forged.body.unwrap().replace("real", "fake"));
    relay.ingest(forged, Vec::new());
    relay.ingest(device.post("genuine"), Vec::new());
    let mut rejected = 0;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && m.sink.event_count(WAVE) < 1 {
        for d in m.poll(Duration::from_millis(100)) {
            if let client_transport::manager::Delivery::Rejected { reason, .. } = d {
                assert!(reason.contains("body"), "{reason}");
                rejected += 1;
            }
        }
    }
    assert_eq!((rejected, m.sink.event_count(WAVE)), (1, 1));
}

#[test]
fn a_cursor_too_old_resyncs_through_history() {
    let relay = MockRelay::new("a");
    relay.set_replay_max(2);
    let device = Device::new();
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let mut m = client_transport::manager::DeliveryManager::new(
        vec![Arc::new(relay.clone()) as Arc<dyn Transport>],
        Some(rights),
        MemorySink::default(),
    );
    m.follow(WAVE).unwrap();
    relay.ingest(device.post("one"), Vec::new());
    let _ = m.poll(Duration::from_millis(500));
    m.unfollow(WAVE);
    for i in 0..5 {
        relay.ingest(device.post(&format!("while away {i}")), Vec::new());
    }
    m.follow(WAVE).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && m.sink.event_count(WAVE) < 6 {
        let _ = m.poll(Duration::from_millis(100));
    }
    assert_eq!(m.sink.event_count(WAVE), 6);
    assert!(m.stats.resyncs >= 1);
}

/// A manager on one mock relay, with the device whose posts it accepts.
fn one_relay() -> (
    MockRelay,
    Device,
    client_transport::manager::DeliveryManager<MemorySink>,
) {
    let relay = MockRelay::new("a");
    let device = Device::new();
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let m = client_transport::manager::DeliveryManager::new(
        vec![Arc::new(relay.clone()) as Arc<dyn Transport>],
        Some(rights),
        MemorySink::default(),
    );
    (relay, device, m)
}

/// Polls until the sink holds `want` events, or five seconds pass.
fn poll_until(
    m: &mut client_transport::manager::DeliveryManager<MemorySink>,
    want: usize,
) -> usize {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && m.sink.event_count(WAVE) < want {
        let _ = m.poll(Duration::from_millis(50));
    }
    m.sink.event_count(WAVE)
}

#[test]
fn a_failed_resync_is_repeated_from_where_it_started() {
    let (relay, device, mut m) = one_relay();
    relay.set_replay_max(2);
    m.follow(WAVE).unwrap();
    relay.ingest(device.post("one"), Vec::new());
    assert_eq!(poll_until(&mut m, 1), 1);
    m.unfollow(WAVE);
    for i in 0..5 {
        relay.ingest(device.post(&format!("while away {i}")), Vec::new());
    }
    relay.fail_next_history(1);
    m.follow(WAVE).unwrap();
    // A live event above the missed ones moves the cursor past them.
    relay.ingest(device.post("live"), Vec::new());
    assert_eq!(poll_until(&mut m, 7), 7);
}

#[test]
fn a_failed_gap_repair_is_repeated_from_where_it_started() {
    let (relay, device, mut m) = one_relay();
    m.follow(WAVE).unwrap();
    relay.ingest(device.post("one"), Vec::new());
    assert_eq!(poll_until(&mut m, 1), 1);
    relay.lose_next(1);
    relay.ingest(device.post("lost"), Vec::new());
    relay.fail_next_history(1);
    relay.ingest(device.post("after the gap"), Vec::new());
    assert_eq!(poll_until(&mut m, 3), 3);
}

#[test]
fn two_failed_repairs_are_repeated_from_the_earlier_one() {
    let (relay, device, mut m) = one_relay();
    m.follow(WAVE).unwrap();
    relay.ingest(device.post("one"), Vec::new());
    assert_eq!(poll_until(&mut m, 1), 1);
    relay.fail_next_history(2);
    for i in 0..2 {
        relay.lose_next(1);
        relay.ingest(device.post(&format!("lost {i}")), Vec::new());
        relay.ingest(device.post(&format!("after gap {i}")), Vec::new());
    }
    assert_eq!(poll_until(&mut m, 5), 5);
}

#[test]
fn a_repeated_catch_up_stops_once_it_succeeds() {
    use client_transport::manager::Delivery;
    let (relay, device, mut m) = one_relay();
    relay.ingest(device.post("before opening"), Vec::new());
    relay.fail_next_history(1);
    let _ = m.follow(WAVE);
    assert_eq!(poll_until(&mut m, 1), 1);
    for _ in 0..5 {
        let again = m.poll(Duration::from_millis(20));
        assert!(
            !again.iter().any(|d| matches!(d, Delivery::Resynced { .. })),
            "{again:?}"
        );
    }
}

#[test]
fn a_failed_first_catch_up_is_repeated() {
    let (relay, device, mut m) = one_relay();
    relay.ingest(device.post("before opening"), Vec::new());
    relay.fail_next_history(1);
    let _ = m.follow(WAVE);
    relay.ingest(device.post("live"), Vec::new());
    assert_eq!(poll_until(&mut m, 2), 2);
}

/// A sink whose next `fail` writes fail, as when the disk is full.
#[derive(Default)]
struct FailingSink<S = MemorySink> {
    inner: S,
    fail: usize,
    /// Drops with one of these contents fail as long as they are listed.
    refuse: Vec<&'static str>,
}

impl<S> FailingSink<S> {
    fn write(&mut self) -> Result<(), StoreError> {
        if self.fail > 0 {
            self.fail -= 1;
            return Err(StoreError("disk full".into()));
        }
        Ok(())
    }
}

impl<S: SyncIndex> SyncIndex for FailingSink<S> {
    fn events_in(&self, wave: &WaveRef, w: TimeWindow) -> Vec<(u64, client_events::EventId)> {
        self.inner.events_in(wave, w)
    }
    fn legacy_top(&self, wave: &WaveRef) -> Option<i64> {
        self.inner.legacy_top(wave)
    }
}

impl<S: EventSink> EventSink for FailingSink<S> {
    fn put(&mut self, item: &Envelope) -> Result<bool, StoreError> {
        self.write()?;
        if let Envelope::Legacy(d) = item
            && self.refuse.contains(&d.content.as_str())
        {
            return Err(StoreError("disk full".into()));
        }
        self.inner.put(item)
    }
    fn remove(&mut self, wave: &WaveRef, target: &ItemRef) -> Result<(), StoreError> {
        self.write()?;
        self.inner.remove(wave, target)
    }
    fn holds_legacy_serial(&self, wave: &WaveRef, serial: i64) -> bool {
        self.inner.holds_legacy_serial(wave, serial)
    }
}

fn failing(sources: Vec<Arc<dyn Transport>>, device: &Device) -> DeliveryManager<FailingSink> {
    let rights: Arc<dyn RightsSource> = Arc::new(StaticRights {
        grants: vec![device.grant.clone()],
    });
    let mut m = DeliveryManager::new(sources, Some(rights), FailingSink::default());
    m.follow(WAVE).unwrap();
    m
}

/// Polls for `d`, returning everything delivered.
fn poll_for(m: &mut DeliveryManager<FailingSink>, d: Duration) -> Vec<Delivery> {
    let end = Instant::now() + d;
    let mut out = Vec::new();
    while Instant::now() < end {
        out.extend(m.poll(Duration::from_millis(50)));
    }
    out
}

fn count(out: &[Delivery], f: impl Fn(&Delivery) -> bool) -> usize {
    out.iter().filter(|d| f(d)).count()
}

#[test]
fn a_copy_from_a_second_source_is_stored_after_a_failed_write() {
    let relays = [MockRelay::new("a"), MockRelay::new("b")];
    let device = Device::new();
    let sources = relays
        .iter()
        .map(|r| Arc::new(r.clone()) as Arc<dyn Transport>)
        .collect();
    let mut m = failing(sources, &device);
    m.sink.fail = 1;
    let e = device.post("kept");
    for r in &relays {
        r.ingest(e.clone(), Vec::new());
    }
    // Shorter than the first retry delay: the second copy is what saves it.
    let mut out = poll_for(&mut m, Duration::from_millis(500));
    assert_eq!(m.sink.inner.event_count(WAVE), 1);
    // The kept copy is dropped, not written again.
    out.extend(poll_for(&mut m, Duration::from_millis(1000)));
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 1);
    assert_eq!(count(&out, |d| matches!(d, Delivery::Duplicate { .. })), 0);
}

#[test]
fn a_failed_write_is_tried_again() {
    let relay = MockRelay::new("a");
    let device = Device::new();
    let mut m = failing(vec![Arc::new(relay.clone())], &device);
    m.sink.fail = 2;
    relay.ingest(device.post("kept"), Vec::new());
    let out = poll_for(&mut m, Duration::from_millis(500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Unsaved { .. })), 1);
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 0);
    // The second try fails too, without a second report; the third works.
    let out = poll_for(&mut m, Duration::from_millis(3500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Unsaved { .. })), 0);
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 1);
    assert_eq!(m.sink.inner.event_count(WAVE), 1);
}

#[test]
fn a_newer_copy_matching_the_store_supersedes_a_failed_update() {
    let h = LegacyHarness::new();
    let device = Device::new();
    let mut m = failing(vec![h.adapters[0].clone()], &device);
    let original = h.api.0.lock().unwrap().create("first");
    let _ = poll_for(&mut m, Duration::from_millis(300));
    assert_eq!(m.sink.inner.legacy_count(WAVE), 1);

    m.sink.fail = 1;
    let mut updated = original.clone();
    updated.json = original.json.replace("first", "updated");
    assert_ne!(updated.json, original.json);
    for drop in [updated, original.clone()] {
        h.api.0.lock().unwrap().sockets[0]
            .lock()
            .unwrap()
            .push_back(Inbound::Drop {
                wave_id: WAVE.into(),
                drop: Box::new(drop),
                prev_serial: None,
            });
    }
    let out = poll_for(&mut m, Duration::from_millis(1600));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Unsaved { .. })), 1);
    assert_eq!(count(&out, |d| matches!(d, Delivery::Duplicate { .. })), 1);
    assert_eq!(
        m.sink.inner.legacy[WAVE][&original.serial_no].json,
        original.json
    );
}

#[test]
fn a_successful_deletion_retires_a_failed_copy() {
    let h = LegacyHarness::new();
    let device = Device::new();
    let mut m = failing(vec![h.adapters[0].clone()], &device);
    let d = h.api.0.lock().unwrap().create("before deletion");
    let _ = poll_for(&mut m, Duration::from_millis(300));
    m.sink.fail = 1;
    for _ in 0..2 {
        h.api.0.lock().unwrap().sockets[0]
            .lock()
            .unwrap()
            .push_back(Inbound::Deleted {
                wave_id: WAVE.into(),
                drop_id: d.id.clone(),
            });
    }
    let out = poll_for(&mut m, Duration::from_millis(1500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Removed { .. })), 1);
    assert_eq!(m.sink.inner.legacy_count(WAVE), 0);
}

#[test]
fn failed_updates_and_deletions_are_tried_again() {
    let h = LegacyHarness::new();
    let device = Device::new();
    let mut m = failing(vec![h.adapters[0].clone()], &device);
    let d = h.api.0.lock().unwrap().create("first");
    let _ = poll_for(&mut m, Duration::from_millis(300));
    assert_eq!(m.sink.inner.legacy_count(WAVE), 1);
    let push = |f: Inbound| {
        h.api.0.lock().unwrap().sockets[0]
            .lock()
            .unwrap()
            .push_back(f)
    };

    m.sink.fail = 1;
    let mut rated = d.clone();
    rated.json = rated.json.replace("first", "rated");
    push(Inbound::Drop {
        wave_id: WAVE.into(),
        drop: Box::new(rated.clone()),
        prev_serial: None,
    });
    let out = poll_for(&mut m, Duration::from_millis(1500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Updated { .. })), 1);
    assert_eq!(m.sink.inner.legacy[WAVE][&d.serial_no].json, rated.json);

    // A deletion that fails is applied later, and drops an unsaved copy.
    m.sink.fail = 2;
    let e = h
        .api
        .0
        .lock()
        .unwrap()
        .create("deleted before it was saved");
    push(Inbound::Deleted {
        wave_id: WAVE.into(),
        drop_id: e.id.clone(),
    });
    let out = poll_for(&mut m, Duration::from_millis(1500));
    assert_eq!(count(&out, |d| matches!(d, Delivery::Removed { .. })), 1);
    assert_eq!(count(&out, |d| matches!(d, Delivery::New { .. })), 0);
    assert_eq!(m.sink.inner.legacy_count(WAVE), 1);
}

/// The server's copy of `d` after an edit.
fn edited(d: &DropRecord, content: &str, updated_at: Option<i64>) -> DropRecord {
    let mut json: serde_json::Value = serde_json::from_str(&d.json).unwrap();
    json["parts"][0]["content"] = content.into();
    json["updated_at"] = updated_at.into();
    DropRecord::from_api(WAVE, &json).unwrap()
}

/// Polls until `done` accepts a delivery, and returns everything delivered.
fn deliveries_until<S: EventSink>(
    m: &mut DeliveryManager<S>,
    done: impl Fn(&Delivery) -> bool,
) -> Vec<Delivery> {
    let end = Instant::now() + Duration::from_secs(10);
    let mut out = Vec::new();
    while !out.iter().any(&done) {
        assert!(Instant::now() < end, "{out:?}");
        out.extend(m.poll(Duration::from_millis(20)));
    }
    out
}

/// The key of a drop version that was stored for the first time.
fn new_key(d: &Delivery) -> Option<&DedupeKey> {
    match d {
        Delivery::New { key, .. } => Some(key),
        _ => None,
    }
}

type Failing<'a> = DeliveryManager<FailingSink<client_transport::sink::StoreSink<'a>>>;

/// Two sources and a store with revision 1 of a drop. A retry of source A
/// has read revision 2 and is held when source B brings revision 3, which
/// the store refuses. `next` gets the manager, revisions 2 and 3, source B's
/// inbox and the release of A's answer.
fn a_newer_write_waits(
    second: impl Fn(&DropRecord) -> Option<i64>,
    third: impl Fn(&DropRecord) -> Option<i64>,
    next: impl FnOnce(
        &mut Failing<'_>,
        [&DropRecord; 2],
        &Mutex<VecDeque<Inbound>>,
        &std::sync::mpsc::Sender<()>,
    ),
) {
    let h = LegacyHarness::new();
    let wait = Duration::from_secs(10);
    let first = h.api.0.lock().unwrap().create("one");
    let two = edited(&first, "two", second(&first));
    let three = edited(&first, "three", third(&first));
    let mut store = client_core::store::Store::open_in_memory().unwrap();
    store.merge(WAVE, std::slice::from_ref(&first)).unwrap();
    let mut m = DeliveryManager::new(
        h.sources(),
        None,
        FailingSink {
            inner: client_transport::sink::StoreSink { store: &mut store },
            fail: 0,
            refuse: vec!["three"],
        },
    );
    m.follow(WAVE).unwrap();
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let b = {
        let mut s = h.api.0.lock().unwrap();
        s.drops[0] = two.clone();
        s.fail_lookup = true;
        s.held_lookup = Some((started_tx, release_rx));
        s.sockets[1].clone()
    };
    push_ref(&h, &first.id);
    started.recv_timeout(wait).unwrap();
    b.lock().unwrap().push_back(Inbound::Drop {
        wave_id: WAVE.into(),
        drop: Box::new(three.clone()),
        prev_serial: None,
    });
    deliveries_until(&mut m, |d| matches!(d, Delivery::Unsaved { .. }));
    next(&mut m, [&two, &three], &b, &release);
}

fn stored(m: &Failing<'_>, d: &DropRecord) -> Option<String> {
    let drop = m.sink.inner.store.get(WAVE, &d.id).unwrap();
    drop.map(|d| d.content)
}

/// The store takes revision 2 while 3 still waits. Then it takes 3.
fn a_waiting_revision_outlives_an_older_answer(
    second: impl Fn(&DropRecord) -> Option<i64>,
    third: impl Fn(&DropRecord) -> Option<i64>,
) {
    a_newer_write_waits(second, third, |m, [two, three], _, release| {
        release.send(()).unwrap();
        let from_a = |d: &Delivery| match d {
            Delivery::New { source, .. } | Delivery::Updated { source, .. } => {
                source == "legacy:fake-0"
            }
            _ => false,
        };
        deliveries_until(m, from_a);
        assert_eq!(stored(m, two).as_deref(), Some("two"));
        m.sink.refuse.clear();
        let end = Instant::now() + Duration::from_secs(10);
        while stored(m, three).as_deref() != Some("three") {
            assert!(Instant::now() < end, "revision 3 was lost");
            let _ = m.poll(Duration::from_millis(20));
        }
        let _ = m.poll(Duration::from_millis(100));
        assert_eq!(stored(m, three).as_deref(), Some("three"));
    });
}

#[test]
fn a_waiting_edit_outlives_an_older_edit_from_another_source() {
    a_waiting_revision_outlives_an_older_answer(
        |d| Some(d.created_at + 1),
        |d| Some(d.created_at + 2),
    );
}

/// An edit in the millisecond of the creation has the dedupe key of the
/// unedited drop, so only the revisions tell the two apart.
#[test]
fn a_waiting_edit_outlives_an_unedited_copy_with_the_same_key() {
    a_waiting_revision_outlives_an_older_answer(|_| None, |d| Some(d.created_at));
}

/// The store refuses both revisions, in either order. Only revision 3 is
/// written later: revision 2 must not follow it.
fn only_the_newest_waiting_revision_is_written(older_first: bool) {
    let h = LegacyHarness::new();
    let first = h.api.0.lock().unwrap().create("one");
    let two = edited(&first, "two", Some(first.created_at + 1));
    let three = edited(&first, "three", Some(first.created_at + 2));
    let mut store = client_core::store::Store::open_in_memory().unwrap();
    store.merge(WAVE, std::slice::from_ref(&first)).unwrap();
    let mut m = DeliveryManager::new(
        h.sources(),
        None,
        FailingSink {
            inner: client_transport::sink::StoreSink { store: &mut store },
            fail: 0,
            refuse: vec!["two", "three"],
        },
    );
    m.follow(WAVE).unwrap();
    let order = if older_first {
        [&two, &three]
    } else {
        [&three, &two]
    };
    for (i, d) in order.into_iter().enumerate() {
        h.api.0.lock().unwrap().sockets[i]
            .lock()
            .unwrap()
            .push_back(Inbound::Drop {
                wave_id: WAVE.into(),
                drop: Box::new(d.clone()),
                prev_serial: None,
            });
        let source = format!("legacy:fake-{i}");
        deliveries_until(
            &mut m,
            |d| matches!(d, Delivery::Unsaved { source: s, .. } if *s == source),
        );
    }
    m.sink.refuse.clear();
    // One pass writes everything that waits.
    let out = deliveries_until(&mut m, |d| new_key(d).is_some());
    let written: Vec<_> = out.iter().filter_map(new_key).collect();
    assert_eq!(written, [&DedupeKey::of_drop(&three)]);
    assert_eq!(stored(&m, &three).as_deref(), Some("three"));
}

#[test]
fn an_older_failed_edit_does_not_wait_beside_a_newer_one() {
    only_the_newest_waiting_revision_is_written(false);
}

#[test]
fn a_newer_failed_edit_replaces_an_older_one() {
    only_the_newest_waiting_revision_is_written(true);
}

#[test]
fn a_deletion_ends_a_waiting_edit_and_outlives_an_older_answer() {
    a_newer_write_waits(
        |d| Some(d.created_at + 1),
        |d| Some(d.created_at + 2),
        |m, [two, three], b, release| {
            b.lock().unwrap().push_back(Inbound::Deleted {
                wave_id: WAVE.into(),
                drop_id: three.id.clone(),
            });
            deliveries_until(m, |d| matches!(d, Delivery::Removed { .. }));
            assert_eq!(stored(m, three), None);
            m.sink.refuse.clear();
            release.send(()).unwrap();
            let older = DedupeKey::of_drop(two);
            let mut out = deliveries_until(m, |d| new_key(d) == Some(&older));
            // Past the retry delay: revision 3 no longer waits.
            let end = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < end {
                out.extend(m.poll(Duration::from_millis(50)));
            }
            let newer = DedupeKey::of_drop(three);
            assert_eq!(count(&out, |d| new_key(d) == Some(&newer)), 0, "{out:?}");
            assert_eq!(stored(m, three), None);
        },
    );
}

// ------------------------------------------------- a fake 6529.io for legacy

/// Tells that a call has begun, then holds it until it is released.
type Gate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[derive(Default)]
struct Server {
    /// The sockets fail until they get another token.
    refused: bool,
    /// The next frame read from a socket is held before the adapter gets it.
    held_frame: Option<Gate>,
    /// The next lookup by ID fails.
    fail_lookup: bool,
    /// Every lookup by ID is announced here and fails after this delay.
    broken_lookups: Option<(Duration, std::sync::mpsc::Sender<String>)>,
    /// The next successful lookup reads its copy, reports that it runs and
    /// answers only once it is released. It fails if `fail_lookup` was set
    /// in the meantime.
    held_lookup: Option<Gate>,
    drops: Vec<DropRecord>,
    serial: i64,
    sockets: Vec<Arc<Mutex<VecDeque<Inbound>>>>,
}

impl Server {
    fn create(&mut self, content: &str) -> DropRecord {
        // Global serials: other waves take some, as on 6529.io.
        self.serial += 3;
        let prev = self.drops.last().map(|d| d.serial_no);
        let json = serde_json::json!({"id": format!("d{}", self.serial), "serial_no": self.serial,
            "created_at": now_ms(), "wave": {"id": WAVE}, "parts": [{"content": content}]});
        let d = DropRecord::from_api(WAVE, &json).unwrap();
        self.drops.push(d.clone());
        for s in &self.sockets {
            s.lock().unwrap().push_back(Inbound::Drop {
                wave_id: WAVE.into(),
                drop: Box::new(d.clone()),
                prev_serial: Some(prev),
            });
        }
        d
    }
}

#[derive(Clone, Default)]
struct FakeApi(Arc<Mutex<Server>>);

impl Api for FakeApi {
    fn wave_drops(&self, _: &str, page: ApiPage) -> Result<Vec<DropRecord>, ApiError> {
        let s = self.0.lock().unwrap();
        let mut v: Vec<DropRecord> = match page {
            ApiPage::Newest { limit } => {
                s.drops.iter().rev().take(limit as usize).cloned().collect()
            }
            ApiPage::Older { serial, limit } => s
                .drops
                .iter()
                .rev()
                .filter(|d| d.serial_no < serial)
                .take(limit as usize)
                .cloned()
                .collect(),
            ApiPage::Newer { serial, limit } => s
                .drops
                .iter()
                .filter(|d| d.serial_no > serial)
                .take(limit as usize)
                .cloned()
                .collect(),
        };
        v.sort_by_key(|d| d.serial_no);
        Ok(v)
    }
    fn create_drop(&self, _: &serde_json::Value) -> Result<DropRecord, ApiError> {
        unreachable!()
    }
    fn drop_by_id(&self, id: &str) -> Result<DropRecord, ApiError> {
        let mut s = self.0.lock().unwrap();
        if let Some((delay, started)) = s.broken_lookups.clone() {
            drop(s);
            let _ = started.send(id.to_owned());
            std::thread::sleep(delay);
            return Err(ApiError::Network("offline".into()));
        }
        if std::mem::take(&mut s.fail_lookup) {
            return Err(ApiError::Network("offline".into()));
        }
        if let Some((started, release)) = s.held_lookup.take() {
            let copy = s.drops.iter().find(|d| d.id == id).cloned().unwrap();
            drop(s);
            started.send(()).unwrap();
            let _ = release.recv();
            if std::mem::take(&mut self.0.lock().unwrap().fail_lookup) {
                return Err(ApiError::Network("offline".into()));
            }
            return Ok(copy);
        }
        s.drops
            .iter()
            .find(|d| d.id == id)
            .cloned()
            .ok_or(ApiError::Http {
                status: 404,
                body: String::new(),
            })
    }
    fn signed_events(&self, _: &str) -> Result<serde_json::Value, ApiError> {
        unreachable!()
    }
    fn session_nonce(&self, _: &str) -> Result<Nonce, ApiError> {
        unreachable!()
    }
    fn session_login(&self, _: &str, _: &Nonce, _: &str) -> Result<Session, ApiError> {
        unreachable!()
    }
}

impl LegacyRest for FakeApi {
    fn send(
        &self,
        method: &str,
        path: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, ApiError> {
        assert_eq!((method, path), ("POST", "/drops"));
        assert!(
            body["device_signature"]["signature"].is_string(),
            "the signature rides along"
        );
        let content = body["parts"][0]["content"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let d = self.0.lock().unwrap().create(&content);
        Ok(serde_json::from_str(&d.json).unwrap())
    }
}

/// An unsigned access token for `sub`, issued at `iat`.
fn token(sub: &str, iat: i64) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let claims = serde_json::json!({"sub": sub, "iat": iat}).to_string();
    let bits: Vec<u8> = claims
        .bytes()
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
        .collect();
    let payload: String = bits
        .chunks(6)
        .map(|c| c.iter().fold(0, |n, bit| n << 1 | bit) << (6 - c.len()))
        .map(|n| char::from(A[usize::from(n)]))
        .collect();
    format!("header.{payload}.signature")
}

struct FakeSocket {
    api: FakeApi,
    /// Whose token the socket was opened with, if it can say.
    identity: Option<String>,
    inbox: Arc<Mutex<VecDeque<Inbound>>>,
    down_until: Option<Instant>,
}

impl FrameSource for FakeSocket {
    fn subscribe(&mut self, _: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn next(&mut self, timeout: Duration) -> Result<Option<Inbound>, String> {
        if let Some(t) = self.down_until {
            if Instant::now() < t {
                // Frames sent while down are lost, as on a dead socket.
                self.inbox.lock().unwrap().clear();
                std::thread::sleep(timeout.min(t - Instant::now()));
                return Ok(None);
            }
            self.down_until = None;
            return Ok(Some(Inbound::Reconnected));
        }
        if self.api.0.lock().unwrap().refused {
            return Err("the server refused the access token".into());
        }
        let got = self.inbox.lock().unwrap().pop_front();
        if got.is_none() {
            std::thread::sleep(timeout.min(Duration::from_millis(5)));
            return Ok(None);
        }
        let gate = self.api.0.lock().unwrap().held_frame.take();
        if let Some((started, release)) = gate {
            started.send(()).unwrap();
            let _ = release.recv();
        }
        Ok(got)
    }
}

impl LegacySocket for FakeSocket {
    fn send_typing(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn kill(&mut self) {
        self.down_until = Some(Instant::now() + Duration::from_millis(300));
    }
    fn is_connected(&self) -> bool {
        self.down_until.is_none()
    }
    fn reauthenticate(&mut self, _: String) {
        self.api.0.lock().unwrap().refused = false;
    }
    fn identity(&self) -> Option<String> {
        self.identity.clone()
    }
}

struct LegacyHarness {
    api: FakeApi,
    adapters: Vec<Arc<LegacyAdapter>>,
    device: Device,
    n: usize,
}

impl LegacyHarness {
    fn new() -> LegacyHarness {
        LegacyHarness::signed_in(Some(&token("alice", 1)))
    }

    /// Sockets opened with this token; `None` when they cannot say.
    fn signed_in(token: Option<&str>) -> LegacyHarness {
        let api = FakeApi::default();
        let adapters = (0..2)
            .map(|i| {
                let inbox = Arc::new(Mutex::new(VecDeque::new()));
                api.0.lock().unwrap().sockets.push(inbox.clone());
                Arc::new(LegacyAdapter::start(
                    format!("legacy:fake-{i}"),
                    Arc::new(api.clone()),
                    Box::new(FakeSocket {
                        api: api.clone(),
                        identity: token.map(|t| identity_key(Some(t))),
                        inbox,
                        down_until: None,
                    }),
                ))
            })
            .collect();
        LegacyHarness {
            api,
            adapters,
            device: Device::new(),
            n: 0,
        }
    }
}

impl Harness for LegacyHarness {
    fn sources(&self) -> Vec<Arc<dyn Transport>> {
        self.adapters
            .iter()
            .map(|a| a.clone() as Arc<dyn Transport>)
            .collect()
    }
    fn rights(&self) -> Option<Arc<dyn RightsSource>> {
        None
    }
    fn wave(&self) -> WaveRef {
        WAVE.into()
    }
    fn write(&mut self, n: usize) -> Result<Vec<(DedupeKey, Instant)>, String> {
        let mut out = Vec::new();
        for _ in 0..n {
            self.n += 1;
            let at = Instant::now();
            let d = self
                .api
                .0
                .lock()
                .unwrap()
                .create(&format!("legacy {}", self.n));
            out.push((DedupeKey::of_drop(&d), at));
        }
        Ok(out)
    }
    fn lose_next(&mut self, i: usize, n: usize) -> bool {
        self.adapters[i].drop_next_frames(n);
        true
    }
    fn break_link(&mut self, i: usize) -> bool {
        self.adapters[i].kill_link();
        std::thread::sleep(Duration::from_millis(50));
        true
    }
    fn fail_publishes(&mut self, i: usize, n: usize) -> bool {
        self.adapters[i].fail_next_publishes(n);
        true
    }
    fn signed_event(&mut self) -> Option<(SignedEvent, Option<DedupeKey>)> {
        self.n += 1;
        Some((self.device.post(&format!("published {}", self.n)), None))
    }
    fn patience(&self) -> Duration {
        Duration::from_secs(2)
    }
}

#[test]
fn the_legacy_adapter_passes_the_suite_on_a_fake_server() {
    let mut h = LegacyHarness::new();
    let (results, sink) = conformance::run(&mut h, MemorySink::default(), 20);
    print("legacy-fake", &results);
    for r in &results {
        assert_eq!(r.outcome, Outcome::Pass, "{}: {}", r.name, r.detail);
    }
    assert_eq!(sink.legacy_count(WAVE), h.api.0.lock().unwrap().drops.len());
    let stats = h.adapters[0].stats();
    assert!(stats.gaps >= 1, "{stats:?}");
    assert_eq!(stats.dropped_for_test, 3);
}

#[test]
fn legacy_refuses_a_second_live_wave_and_routes_typing() {
    let h = LegacyHarness::new();
    let (tx, rx) = std::sync::mpsc::channel();
    let a = &h.adapters[0];
    a.subscribe(Filter::wave(WAVE), None, tx.clone()).unwrap();
    assert!(matches!(
        a.subscribe(Filter::wave("other"), None, tx.clone()),
        Err(TransportError::Unsupported(_))
    ));
    a.subscribe(Filter::Activity(vec![]), None, tx).unwrap();
    assert!(
        a.send_ephemeral(&WAVE.to_string(), EphemeralKind::Typing)
            .is_ok()
    );
    assert!(
        a.send_ephemeral(&"other".to_string(), EphemeralKind::Typing)
            .is_err()
    );
    assert_eq!(a.caps().max_live_waves, 1);
    assert!(matches!(
        a.fetch_body(&[0; 32]),
        Err(TransportError::Unsupported(_))
    ));
    drop(rx);
}

/// Edits a stored drop on the server and pushes only a reference to it.
/// `newer` drops above it are already in the store.
fn edit_by_reference(newer: i64, fail: bool) {
    let h = LegacyHarness::new();
    let mut store = client_core::store::Store::open_in_memory().unwrap();
    let (d, top) = {
        let mut s = h.api.0.lock().unwrap();
        let d = s.create("original");
        for _ in 0..newer {
            s.create("newer");
        }
        store.merge(WAVE, &s.drops).unwrap();
        (d, s.drops.last().unwrap().serial_no)
    };
    store.add_coverage(WAVE, 0, top).unwrap();
    // More than one page below the top, only its ID leads to the drop.
    let last_page = h
        .api
        .wave_drops(
            WAVE,
            ApiPage::Older {
                serial: top + 1,
                limit: 200,
            },
        )
        .unwrap();
    assert_eq!(last_page.iter().any(|x| x.id == d.id), newer < 200);

    let mut m = DeliveryManager::new(
        vec![h.adapters[0].clone() as Arc<dyn Transport>],
        None,
        client_transport::sink::StoreSink { store: &mut store },
    );
    m.follow(WAVE).unwrap();
    let _ = m.poll(Duration::from_millis(200));
    let text = |s: &client_core::store::Store| s.get(WAVE, &d.id).unwrap().unwrap().content;
    assert_eq!(text(m.sink.store), "original");
    {
        let mut s = h.api.0.lock().unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&d.json).unwrap();
        json["parts"][0]["content"] = "edited".into();
        json["updated_at"] = (now_ms() + 1).into();
        s.drops[0] = DropRecord::from_api(WAVE, &json).unwrap();
        s.fail_lookup = fail;
        s.sockets[0].lock().unwrap().push_back(Inbound::DropRef {
            wave_id: WAVE.into(),
            drop_id: d.id.clone(),
            serial_no: d.serial_no,
            update_type: "DROP_UPDATE".into(),
        });
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline && text(m.sink.store) != "edited" {
        let _ = m.poll(Duration::from_millis(50));
    }
    assert!(!h.api.0.lock().unwrap().fail_lookup);
    assert_eq!(text(m.sink.store), "edited");
    assert_eq!(m.sink.store.count(WAVE).unwrap(), 1 + newer);
}

#[test]
fn an_edit_by_reference_updates_the_cached_drop() {
    edit_by_reference(0, false);
}

#[test]
fn an_edit_by_reference_survives_a_failed_lookup() {
    edit_by_reference(0, true);
}

#[test]
fn an_edit_of_an_older_drop_updates_the_cached_drop() {
    edit_by_reference(250, false);
}

#[test]
fn an_edit_of_an_older_drop_survives_a_failed_lookup() {
    edit_by_reference(250, true);
}

fn push_ref(h: &LegacyHarness, id: &str) {
    h.api.0.lock().unwrap().sockets[0]
        .lock()
        .unwrap()
        .push_back(Inbound::DropRef {
            wave_id: WAVE.into(),
            drop_id: id.into(),
            serial_no: 1,
            update_type: "DROP_UPDATE".into(),
        });
}

#[test]
fn a_slow_retry_does_not_hold_up_other_drops() {
    let h = LegacyHarness::new();
    let (tx, rx) = std::sync::mpsc::channel();
    h.adapters[0]
        .subscribe(Filter::wave(WAVE), None, tx)
        .unwrap();
    let (started_tx, started) = std::sync::mpsc::channel();
    let wait = Duration::from_secs(10);
    h.api.0.lock().unwrap().broken_lookups = Some((Duration::ZERO, started_tx.clone()));
    for id in ["a", "b", "c"] {
        push_ref(&h, id);
        started.recv_timeout(wait).unwrap();
        assert!(matches!(
            rx.recv_timeout(wait).unwrap().signal,
            Signal::Resync { .. }
        ));
    }
    // From here on every retry takes far longer than a drop may wait.
    let slow = Duration::from_secs(3);
    h.api.0.lock().unwrap().broken_lookups = Some((slow, started_tx));
    started.recv_timeout(wait).unwrap();
    let t = Instant::now();
    h.api.0.lock().unwrap().create("unrelated");
    loop {
        if let Signal::LegacyDrop { drop, .. } = rx.recv_timeout(wait).unwrap().signal {
            assert_eq!(drop.content, "unrelated");
            break;
        }
    }
    assert!(t.elapsed() < slow / 2, "{:?}", t.elapsed());
}

#[derive(Clone, Copy)]
enum Stop {
    Unsubscribe,
    ReceiverGone,
    Deleted,
}

/// After one failed lookup nothing may ask for the drop again.
fn no_retry_after(stop: Stop) {
    let h = LegacyHarness::new();
    let a = &h.adapters[0];
    let (tx, rx) = std::sync::mpsc::channel();
    let sub = a.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let mut rx = Some(rx);
    if matches!(stop, Stop::ReceiverGone) {
        rx = None;
    }
    let (started_tx, started) = std::sync::mpsc::channel();
    h.api.0.lock().unwrap().broken_lookups = Some((Duration::ZERO, started_tx));
    push_ref(&h, "gone");
    started.recv_timeout(Duration::from_secs(5)).unwrap();
    if let Some(rx) = &rx {
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }
    match stop {
        Stop::Unsubscribe => a.unsubscribe(sub),
        Stop::ReceiverGone => {}
        Stop::Deleted => h.api.0.lock().unwrap().sockets[0]
            .lock()
            .unwrap()
            .push_back(Inbound::Deleted {
                wave_id: WAVE.into(),
                drop_id: "gone".into(),
            }),
    }
    // The first retry would be due after one second.
    assert!(started.recv_timeout(Duration::from_secs(2)).is_err());
}

#[test]
fn unsubscribing_stops_the_retries() {
    no_retry_after(Stop::Unsubscribe);
}

#[test]
fn a_failed_send_to_the_last_receiver_stops_the_retries() {
    no_retry_after(Stop::ReceiverGone);
}

#[test]
fn a_deletion_stops_the_retries() {
    no_retry_after(Stop::Deleted);
}

/// A retry has read the old copy when a newer edit or a deletion arrives.
/// Its late answer must not reach the subscriber.
fn a_late_answer(deleted: bool) {
    let h = LegacyHarness::new();
    let (tx, rx) = std::sync::mpsc::channel();
    h.adapters[0]
        .subscribe(Filter::wave(WAVE), None, tx)
        .unwrap();
    let wait = Duration::from_secs(5);
    let d = h.api.0.lock().unwrap().create("old");
    assert!(matches!(
        rx.recv_timeout(wait).unwrap().signal,
        Signal::LegacyDrop { .. }
    ));
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    {
        let mut s = h.api.0.lock().unwrap();
        s.fail_lookup = true;
        s.held_lookup = Some((started_tx, release_rx));
    }
    push_ref(&h, &d.id);
    assert!(matches!(
        rx.recv_timeout(wait).unwrap().signal,
        Signal::Resync { .. }
    ));
    started.recv_timeout(wait).unwrap();

    let event = if deleted {
        Inbound::Deleted {
            wave_id: WAVE.into(),
            drop_id: d.id.clone(),
        }
    } else {
        let mut json: serde_json::Value = serde_json::from_str(&d.json).unwrap();
        json["parts"][0]["content"] = "newer".into();
        json["updated_at"] = (now_ms() + 1).into();
        Inbound::Drop {
            wave_id: WAVE.into(),
            drop: Box::new(DropRecord::from_api(WAVE, &json).unwrap()),
            prev_serial: None,
        }
    };
    h.api.0.lock().unwrap().sockets[0]
        .lock()
        .unwrap()
        .push_back(event);
    match rx.recv_timeout(wait).unwrap().signal {
        Signal::Deleted { .. } => assert!(deleted),
        Signal::LegacyDrop { drop, .. } => assert_eq!(drop.content, "newer"),
        other => panic!("{other:?}"),
    }
    let before = h.adapters[0].stats().refs_fetched;
    release.send(()).unwrap();
    // The adapter has taken the answer once it counts the lookup.
    let deadline = Instant::now() + wait;
    while h.adapters[0].stats().refs_fetched == before {
        assert!(Instant::now() < deadline, "the answer was never taken");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
}

#[test]
fn a_late_answer_does_not_replace_a_newer_edit() {
    a_late_answer(false);
}

#[test]
fn a_late_answer_does_not_bring_back_a_deleted_drop() {
    a_late_answer(true);
}

/// How far the work for a pushed reference has come when things change.
#[derive(Clone, Copy, PartialEq)]
enum Stage {
    /// The socket has read the frame; the adapter has not handled it.
    Frame,
    /// The first lookup is running.
    First,
    /// The retry of one drop is running and holds up that of a second.
    Retries,
}

#[derive(Clone, Copy)]
enum Change {
    /// Unsubscribe, then follow the same Wave again.
    Reopen,
    /// Follow the Wave a second time, then end the first subscription.
    Handover,
    /// A token of another account.
    Account,
    /// An empty token: signed out.
    SignOut,
    Close,
    /// A rotated token of the same account.
    Renewal,
    /// The server refuses the token; then one of this wallet follows.
    Refused(&'static str),
}

/// Holds the work for edited drops at `stage`, applies `change`, releases
/// the work and returns how many edits arrive, out of how many. A reference
/// pushed after that must arrive in any case, unless the adapter is closed.
fn edits_after(h: &LegacyHarness, stage: Stage, change: Change) -> (usize, usize) {
    let wait = Duration::from_secs(10);
    let a = &h.adapters[0];
    let (tx, rx) = std::sync::mpsc::channel();
    let sub = a.subscribe(Filter::wave(WAVE), None, tx.clone()).unwrap();
    let edits = if stage == Stage::Retries { 2 } else { 1 };
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let gate = Some((started_tx, release_rx));
    let ids: Vec<String> = {
        let mut s = h.api.0.lock().unwrap();
        // Only this adapter's socket may meet the gate.
        s.sockets.truncate(1);
        for _ in 0..edits {
            s.create("old");
        }
        for d in &mut s.drops {
            *d = edited(d, "edited", Some(d.created_at + 1));
        }
        s.drops.iter().map(|d| d.id.clone()).collect()
    };
    // The drops themselves arrive first.
    for _ in 0..edits {
        rx.recv_timeout(wait).unwrap();
    }
    let resync = || {
        let signal = rx.recv_timeout(wait).unwrap().signal;
        assert!(matches!(signal, Signal::Resync { .. }), "{signal:?}");
    };
    {
        let mut s = h.api.0.lock().unwrap();
        s.fail_lookup = stage == Stage::Retries;
        match stage {
            Stage::Frame => s.held_frame = gate,
            Stage::First | Stage::Retries => s.held_lookup = gate,
        }
    }
    push_ref(h, &ids[0]);
    if stage == Stage::Retries {
        resync();
    }
    started.recv_timeout(wait).unwrap();
    if stage == Stage::Retries {
        // Queued: only one retry runs at a time.
        h.api.0.lock().unwrap().fail_lookup = true;
        push_ref(h, &ids[1]);
        resync();
    }

    let reopen = || a.subscribe(Filter::wave(WAVE), None, tx.clone()).unwrap();
    match change {
        Change::Reopen => {
            a.unsubscribe(sub);
            reopen();
        }
        Change::Handover => {
            reopen();
            a.unsubscribe(sub);
        }
        Change::Account => a.reauthenticate(token("bob", 2)),
        Change::SignOut => a.reauthenticate(String::new()),
        Change::Close => a.close(),
        Change::Renewal => a.reauthenticate(token("Alice", 2)),
        Change::Refused(next) => {
            h.api.0.lock().unwrap().refused = true;
            let end = Instant::now() + wait;
            while !matches!(a.status(), LinkStatus::Failed(_)) {
                assert!(Instant::now() < end, "{:?}", a.status());
                std::thread::sleep(Duration::from_millis(5));
            }
            a.reauthenticate(token(next, 2));
        }
    }
    release.send(()).unwrap();

    // The queued retry is due one second after its first lookup.
    let end = Instant::now() + Duration::from_secs(if edits == 2 { 3 } else { 1 });
    let mut arrived = 0;
    while let Ok(t) = rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
        if let Signal::LegacyDrop { drop, .. } = t.signal {
            assert_eq!(drop.content, "edited");
            arrived += 1;
        }
    }
    if !matches!(change, Change::Close) {
        push_ref(h, &ids[0]);
        let signal = rx.recv_timeout(wait).unwrap().signal;
        assert!(matches!(signal, Signal::LegacyDrop { .. }), "{signal:?}");
    }
    (arrived, edits)
}

#[test]
fn retries_end_with_their_subscription() {
    for change in [Change::Reopen, Change::Handover] {
        let h = LegacyHarness::new();
        assert_eq!(edits_after(&h, Stage::Retries, change), (0, 2));
    }
}

#[test]
fn a_first_lookup_ends_with_its_subscription() {
    for change in [Change::Reopen, Change::Handover, Change::Close] {
        let h = LegacyHarness::new();
        assert_eq!(edits_after(&h, Stage::First, change), (0, 1));
    }
}

#[test]
fn retries_end_with_the_account() {
    for change in [Change::Account, Change::SignOut, Change::Refused("bob")] {
        let h = LegacyHarness::new();
        assert_eq!(edits_after(&h, Stage::Retries, change), (0, 2));
    }
}

#[test]
fn a_first_lookup_ends_with_the_account() {
    for (stage, lookups) in [(Stage::Frame, 0), (Stage::First, 1)] {
        let h = LegacyHarness::new();
        assert_eq!(edits_after(&h, stage, Change::Account), (0, 1));
        // The reference pushed afterwards needs one lookup of its own.
        assert_eq!(h.adapters[0].stats().refs_fetched, lookups + 1);
    }
}

/// A deletion is being read when the host hands over a token. Returns
/// whether it still arrives; the frame after it always does.
fn frame_in_progress_arrives(h: &LegacyHarness, next: &str) -> bool {
    let wait = Duration::from_secs(10);
    let a = &h.adapters[0];
    let (tx, rx) = std::sync::mpsc::channel();
    a.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    h.api.0.lock().unwrap().held_frame = Some((started_tx, release_rx));
    let push = |id: &str| {
        let s = h.api.0.lock().unwrap();
        s.sockets[0].lock().unwrap().push_back(Inbound::Deleted {
            wave_id: WAVE.into(),
            drop_id: id.into(),
        });
    };
    push("first");
    started.recv_timeout(wait).unwrap();
    a.reauthenticate(token(next, 2));
    release.send(()).unwrap();
    push("second");
    let mut first = false;
    loop {
        match rx.recv_timeout(wait).unwrap().signal {
            Signal::Deleted { target, .. } if target == ItemRef::LegacyDrop("first".into()) => {
                first = true;
            }
            Signal::Deleted { .. } => return first,
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_frame_in_progress_ends_with_the_account() {
    assert!(!frame_in_progress_arrives(&LegacyHarness::new(), "bob"));
}

#[test]
fn a_frame_in_progress_survives_a_token_rotation() {
    assert!(frame_in_progress_arrives(&LegacyHarness::new(), "Alice"));
}

/// Without a known account there is no switch to detect, and no new
/// connection whose resync would bring the frame back.
#[test]
fn a_frame_in_progress_survives_the_first_known_account() {
    let h = LegacyHarness::signed_in(None);
    assert!(frame_in_progress_arrives(&h, "alice"));
}

/// B follows the Wave while a lookup for A is running. Its answer, or the
/// resync after a failure, is for A only. The next new drop reaches both.
fn joined_during_a_lookup(retry: bool, fails: bool, a_gone: bool) {
    let h = LegacyHarness::new();
    let adapter = &h.adapters[0];
    let wait = Duration::from_secs(10);
    let next = |rx: &std::sync::mpsc::Receiver<Tagged>| rx.recv_timeout(wait).unwrap().signal;
    let is = |signal: Signal, want: &str| match signal {
        Signal::LegacyDrop { drop, .. } => assert_eq!(drop.content, want),
        other => panic!("{other:?} instead of {want}"),
    };
    let (tx, a) = std::sync::mpsc::channel();
    adapter.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let d = h.api.0.lock().unwrap().create("old");
    is(next(&a), "old");
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    {
        let mut s = h.api.0.lock().unwrap();
        s.drops[0] = edited(&d, "edited", Some(d.created_at + 1));
        s.fail_lookup = retry;
        s.held_lookup = Some((started_tx, release_rx));
    }
    push_ref(&h, &d.id);
    if retry {
        assert!(matches!(next(&a), Signal::Resync { .. }));
    }
    started.recv_timeout(wait).unwrap();

    let (tx, b) = std::sync::mpsc::channel();
    adapter.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let a = (!a_gone).then_some(a);
    // After another failure the next retry waits until the test is over.
    let (next_tx, _next_started) = std::sync::mpsc::channel();
    let (_next_release, next_rx) = std::sync::mpsc::channel();
    {
        let mut s = h.api.0.lock().unwrap();
        s.fail_lookup = fails;
        s.held_lookup = fails.then_some((next_tx, next_rx));
    }
    let before = adapter.stats().refs_fetched;
    release.send(()).unwrap();
    let end = Instant::now() + wait;
    while adapter.stats().refs_fetched == before {
        assert!(Instant::now() < end, "the answer was never taken");
        std::thread::sleep(Duration::from_millis(5));
    }
    h.api.0.lock().unwrap().create("new");
    // Nothing came before it.
    is(next(&b), "new");
    if let Some(a) = a {
        if !fails {
            is(next(&a), "edited");
        } else if !retry {
            assert!(matches!(next(&a), Signal::Resync { .. }));
        }
        is(next(&a), "new");
    }
}

#[test]
fn a_first_lookup_answers_only_its_own_subscriptions() {
    for a_gone in [false, true] {
        joined_during_a_lookup(false, false, a_gone);
        joined_during_a_lookup(false, true, a_gone);
    }
}

#[test]
fn a_retry_answers_only_its_own_subscriptions() {
    for a_gone in [false, true] {
        joined_during_a_lookup(true, false, a_gone);
        joined_during_a_lookup(true, true, a_gone);
    }
}

/// The looked-up drop is new, and B did not get it. The next drop shows a
/// gap, also when it was the first drop of all, and when one more is lost.
fn a_gap_after_a_looked_up_drop(first: bool, lost: bool) {
    let h = LegacyHarness::new();
    let adapter = &h.adapters[0];
    let wait = Duration::from_secs(10);
    let (tx, a) = std::sync::mpsc::channel();
    adapter.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let one = (!first).then(|| {
        let one = h.api.0.lock().unwrap().create("one");
        a.recv_timeout(wait).unwrap();
        one.serial_no
    });
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let two = {
        let mut s = h.api.0.lock().unwrap();
        s.held_lookup = Some((started_tx, release_rx));
        // Only the reference to the second drop is pushed.
        let sockets = std::mem::take(&mut s.sockets);
        let two = s.create("two");
        s.sockets = sockets;
        two
    };
    push_ref(&h, &two.id);
    started.recv_timeout(wait).unwrap();
    let (tx, b) = std::sync::mpsc::channel();
    adapter.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    release.send(()).unwrap();
    let signal = a.recv_timeout(wait).unwrap().signal;
    assert!(matches!(signal, Signal::LegacyDrop { .. }), "{signal:?}");
    if lost {
        adapter.drop_next_frames(1);
        h.api.0.lock().unwrap().create("lost");
    }
    h.api.0.lock().unwrap().create("three");
    // The gap starts after the last drop that both have got.
    let known = one.unwrap_or(two.serial_no - 1);
    for rx in [&a, &b] {
        match rx.recv_timeout(wait).unwrap().signal {
            Signal::Gap {
                hint: GapHint::PrevSerial { have, .. },
                ..
            } => assert_eq!(have, known),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_looked_up_drop_does_not_hide_a_gap_from_a_later_subscription() {
    for lost in [false, true] {
        a_gap_after_a_looked_up_drop(false, lost);
        a_gap_after_a_looked_up_drop(true, lost);
    }
}

#[test]
fn a_looked_up_drop_of_another_wave_is_not_delivered() {
    let h = LegacyHarness::new();
    let adapter = &h.adapters[0];
    let wait = Duration::from_secs(10);
    let (tx, rx) = std::sync::mpsc::channel();
    adapter.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let mut s = h.api.0.lock().unwrap();
    let d = s.create("old");
    let json: serde_json::Value = serde_json::from_str(&d.json).unwrap();
    s.drops[0] = DropRecord::from_api("another-wave", &json).unwrap();
    s.drops[0].wave_id = "another-wave".into();
    drop(s);
    push_ref(&h, &d.id);
    let end = Instant::now() + wait;
    while adapter.stats().refs_fetched == 0 {
        assert!(Instant::now() < end, "the lookup never ran");
        std::thread::sleep(Duration::from_millis(5));
    }
    h.api.0.lock().unwrap().create("new");
    for want in ["old", "new"] {
        match rx.recv_timeout(wait).unwrap().signal {
            Signal::LegacyDrop { drop, .. } => {
                assert_eq!((drop.wave_id.as_str(), drop.content.as_str()), (WAVE, want));
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_retry_goes_on_while_one_of_its_subscriptions_is_open() {
    let h = LegacyHarness::new();
    let a = &h.adapters[0];
    let wait = Duration::from_secs(10);
    let (first_tx, _first) = std::sync::mpsc::channel();
    let (tx, rx) = std::sync::mpsc::channel();
    let first = a.subscribe(Filter::wave(WAVE), None, first_tx).unwrap();
    a.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let d = h.api.0.lock().unwrap().create("one");
    let signal = rx.recv_timeout(wait).unwrap().signal;
    assert!(matches!(signal, Signal::LegacyDrop { .. }), "{signal:?}");
    let (started_tx, started) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    {
        let mut s = h.api.0.lock().unwrap();
        s.fail_lookup = true;
        s.held_lookup = Some((started_tx, release_rx));
    }
    push_ref(&h, &d.id);
    let signal = rx.recv_timeout(wait).unwrap().signal;
    assert!(matches!(signal, Signal::Resync { .. }), "{signal:?}");
    started.recv_timeout(wait).unwrap();
    a.unsubscribe(first);
    release.send(()).unwrap();
    let signal = rx.recv_timeout(wait).unwrap().signal;
    assert!(matches!(signal, Signal::LegacyDrop { .. }), "{signal:?}");
}

#[test]
fn a_renewed_token_keeps_every_lookup() {
    for (stage, change) in [
        (Stage::Frame, Change::Renewal),
        (Stage::First, Change::Renewal),
        (Stage::Retries, Change::Renewal),
        (Stage::Retries, Change::Refused("alice")),
    ] {
        let h = LegacyHarness::new();
        let (arrived, edits) = edits_after(&h, stage, change);
        assert_eq!(arrived, edits);
    }
}

#[test]
fn a_token_ends_the_retries_of_an_unknown_account() {
    let h = LegacyHarness::signed_in(None);
    assert_eq!(edits_after(&h, Stage::Retries, Change::Renewal), (0, 2));
}

#[test]
fn a_failed_reference_fetch_is_caught_up() {
    let h = LegacyHarness::new();
    let mut m = client_transport::manager::DeliveryManager::new(
        vec![h.adapters[0].clone() as Arc<dyn Transport>],
        None,
        MemorySink::default(),
    );
    m.follow(WAVE).unwrap();
    {
        // The drop is listed, but the first fetch by id finds nothing.
        let mut s = h.api.0.lock().unwrap();
        let sockets = std::mem::take(&mut s.sockets);
        let d = s.create("too large for a frame");
        s.sockets = sockets;
        s.sockets[0].lock().unwrap().push_back(Inbound::DropRef {
            wave_id: WAVE.into(),
            drop_id: "not-readable-yet".into(),
            serial_no: d.serial_no,
            update_type: "DROP_UPDATE".into(),
        });
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && m.sink.legacy_count(WAVE) < 1 {
        let _ = m.poll(Duration::from_millis(50));
    }
    assert_eq!(m.sink.legacy_count(WAVE), 1);
}
