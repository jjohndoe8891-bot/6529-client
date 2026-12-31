//! Changing accounts on an open `LegacyAdapter`: what was read for the
//! previous account must not be delivered as the new one's.

use client_core::api::{Api, ApiError, DropRecord, Nonce, Page, Session};
use client_core::transport::{Inbound, Transport as FrameSource};
use client_core::ws::{Purpose, WsOptions, WsTransport};
use client_transport::legacy::{LegacyAdapter, LegacyRest, LegacySocket};
use client_transport::manager::{Delivery, DeliveryManager};
use client_transport::model::{Filter, Signal, Tagged};
use client_transport::ports::Transport;
use client_transport::sink::MemorySink;
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tungstenite::Message;

const WAVE: &str = "w1";
const PATIENCE: Duration = Duration::from_secs(5);

/// An empty history. A fetch by id reports that it began, then waits.
struct Rest {
    began: Sender<()>,
    go: Mutex<Receiver<()>>,
}

fn drop_json(id: &str) -> serde_json::Value {
    serde_json::json!({"id": id, "serial_no": 5, "created_at": 1,
        "wave": {"id": WAVE}, "parts": [{"content": "for the first account"}]})
}

impl Api for Rest {
    fn wave_drops(&self, _: &str, _: Page) -> Result<Vec<DropRecord>, ApiError> {
        Ok(Vec::new())
    }
    fn drop_by_id(&self, id: &str) -> Result<DropRecord, ApiError> {
        self.began.send(()).unwrap();
        self.go.lock().unwrap().recv_timeout(PATIENCE).unwrap();
        DropRecord::from_api(WAVE, &drop_json(id))
    }
    fn create_drop(&self, _: &serde_json::Value) -> Result<DropRecord, ApiError> {
        unreachable!()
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

impl LegacyRest for Rest {
    fn send(&self, _: &str, _: &str, _: &serde_json::Value) -> Result<serde_json::Value, ApiError> {
        unreachable!()
    }
}

/// An unsigned token for a made-up wallet, valid for the next hour.
fn tok(sub: &str, iat: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let enc = |v: serde_json::Value| client_codec::arweave::b64url_encode(v.to_string().as_bytes());
    format!(
        "{}.{}.sig",
        enc(serde_json::json!({"alg": "HS256", "typ": "JWT"})),
        enc(serde_json::json!({"sub": sub, "role": "r", "iat": iat, "exp": now + 3600}))
    )
}

/// A local app-socket server: accepts every token, and sends the frames
/// pushed to it on its first connection.
fn server() -> (String, Sender<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let (push, frames) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        let mut frames = Some(frames);
        for stream in listener.incoming() {
            let frames = frames.take();
            std::thread::spawn(move || {
                let mut ws = tungstenite::accept(stream.unwrap()).unwrap();
                ws.get_ref()
                    .set_read_timeout(Some(Duration::from_millis(10)))
                    .unwrap();
                loop {
                    match ws.read() {
                        Ok(Message::Text(t)) if t.as_str().contains("\"AUTHENTICATE\"") => {
                            ws.send(Message::text(r#"{"type":"AUTHENTICATED"}"#))
                                .unwrap();
                        }
                        Ok(_) => {}
                        Err(tungstenite::Error::Io(e))
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => return,
                    }
                    while let Some(f) = frames.as_ref().and_then(|r| r.try_recv().ok()) {
                        ws.send(Message::text(f)).unwrap();
                    }
                }
            });
        }
    });
    (url, push)
}

struct Host {
    adapter: Arc<LegacyAdapter>,
    push: Sender<String>,
    fetching: Receiver<()>,
    go: Sender<()>,
}

/// An adapter on the real socket, signed in as `0xaaa`.
fn host() -> Host {
    let (url, push) = server();
    let opts = WsOptions::new(&url, Some(tok("0xaaa", 1)), Purpose::App);
    let socket = WsTransport::connect(opts).unwrap();
    let (began, fetching) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    let rest = Rest {
        began,
        go: Mutex::new(wait),
    };
    let adapter = Arc::new(LegacyAdapter::start(
        "legacy:test".into(),
        Arc::new(rest),
        Box::new(socket),
    ));
    Host {
        adapter,
        push,
        fetching,
        go,
    }
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < end, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A drop waits in the manager's channel when the host hands over a token
/// for `next`. Returns how many drops the manager stores afterwards.
fn stored_after_a_token_for(next: &str) -> usize {
    let h = host();
    let mut m = DeliveryManager::new(vec![h.adapter.clone()], None, MemorySink::default());
    m.follow(WAVE).unwrap();
    let frame = serde_json::json!({"type": "DROP_UPDATE", "data": drop_json("d5")});
    h.push.send(frame.to_string()).unwrap();
    until("the drop is handed over", || h.adapter.stats().drops == 1);
    assert_eq!(m.sink.legacy_count(WAVE), 0, "not read yet");
    h.adapter.reauthenticate(tok(next, 2));
    until("the token is used", || {
        h.adapter
            .ws_stats()
            .is_some_and(|s| s.reauths == 1 || s.reconnects == 1)
    });
    // Another account means a new connection, which ends in a catch-up.
    let switched = h.adapter.ws_stats().unwrap().reconnects == 1;
    assert_eq!(switched, next != "0xaaa");
    let mut got = Vec::new();
    until("the signals are read", || {
        got.extend(m.poll(Duration::from_millis(50)));
        got.iter().any(|d| match d {
            Delivery::Resynced { .. } => switched,
            Delivery::New { .. } => !switched,
            _ => false,
        })
    });
    m.sink.legacy_count(WAVE)
}

#[test]
fn a_waiting_drop_is_not_stored_after_an_account_change() {
    assert_eq!(stored_after_a_token_for("0xbbb"), 0);
}

#[test]
fn a_waiting_drop_is_stored_after_a_token_rotation() {
    assert_eq!(stored_after_a_token_for("0xaaa"), 1);
}

/// The adapter is fetching a drop when the host hands over a token for
/// `next`. Returns whether the drop is delivered afterwards.
fn fetched_drop_arrives_after_a_token_for(next: &str) -> bool {
    let h = host();
    let (tx, rx) = mpsc::channel::<Tagged>();
    h.adapter.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    let frame = serde_json::json!({"type": "DROP_UPDATE_REF",
        "data": {"wave_id": WAVE, "drop_id": "d5", "serial_no": 5}});
    h.push.send(frame.to_string()).unwrap();
    h.fetching.recv_timeout(PATIENCE).unwrap();
    h.adapter.reauthenticate(tok(next, 2));
    // Everything received from here on was sent after the call returned.
    assert!(rx.try_recv().is_err());
    h.go.send(()).unwrap();
    match rx.recv_timeout(PATIENCE).unwrap().signal {
        Signal::LegacyDrop { .. } => true,
        Signal::Resync { .. } => false,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_drop_being_fetched_is_not_delivered_after_an_account_change() {
    assert!(!fetched_drop_arrives_after_a_token_for("0xbbb"));
}

#[test]
fn a_drop_being_fetched_is_delivered_after_a_token_rotation() {
    assert!(fetched_drop_arrives_after_a_token_for("0xaaa"));
}

/// A host got two hints, then hands over a token for `next` before using
/// them. Returns whether they still belong to the adapter's session.
fn waiting_hints_are_current_after_a_token_for(next: &str) -> Vec<bool> {
    let h = host();
    let (tx, rx) = mpsc::channel::<Tagged>();
    h.adapter
        .subscribe(Filter::Inbox(String::new()), None, tx)
        .unwrap();
    for g in ["0x01", "0x02"] {
        let frame = serde_json::json!({"type": "E2EE_WELCOME", "data": {"group": g}});
        h.push.send(frame.to_string()).unwrap();
    }
    until("the hints are handed over", || {
        h.adapter.stats().frames == 2
    });
    // `frames` is counted just before the second hint is sent.
    let mut got = vec![rx.recv_timeout(PATIENCE).unwrap()];
    got.push(rx.recv_timeout(PATIENCE).unwrap());
    h.adapter.reauthenticate(tok(next, 2));
    let now = h.adapter.session();
    got.iter().map(|t| t.session == now).collect()
}

#[test]
fn a_host_can_tell_signals_of_the_previous_account() {
    assert_eq!(
        waiting_hints_are_current_after_a_token_for("0xbbb"),
        [false, false]
    );
    assert_eq!(
        waiting_hints_are_current_after_a_token_for("0xaaa"),
        [true, true]
    );
}

/// Reads up to the catch-up of session `n`; everything else is an error.
fn catch_up_of_session(rx: &Receiver<Tagged>, n: u64) {
    loop {
        let t = rx.recv_timeout(PATIENCE).unwrap();
        assert!(matches!(t.signal, Signal::Resync { .. }), "{t:?}");
        if t.session == n {
            return;
        }
    }
}

#[test]
fn two_changes_in_a_row_end_in_the_last_session() {
    let h = host();
    let (tx, rx) = mpsc::channel::<Tagged>();
    h.adapter.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    h.adapter.reauthenticate(tok("0xbbb", 2));
    h.adapter.reauthenticate(tok("0xaaa", 3));
    assert_eq!(h.adapter.session(), 2);
    catch_up_of_session(&rx, 2);
}

/// A socket of `0xaaa` that reports each read, then returns what it is told.
struct Scripted {
    reading: Sender<()>,
    result: Receiver<Result<Option<Inbound>, String>>,
}

impl FrameSource for Scripted {
    fn subscribe(&mut self, _: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn next(&mut self, _: Duration) -> Result<Option<Inbound>, String> {
        let _ = self.reading.send(());
        self.result.recv_timeout(PATIENCE).unwrap_or(Ok(None))
    }
}

impl LegacySocket for Scripted {
    fn send_typing(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn kill(&mut self) {}
    fn is_connected(&self) -> bool {
        true
    }
    fn identity(&self) -> Option<String> {
        Some(client_core::session::identity_key(Some(&tok("0xaaa", 1))))
    }
}

/// The account changes while the socket is about to return `last`.
fn change_during_a_read(last: Result<Option<Inbound>, String>) {
    let (reading, reads) = mpsc::channel();
    let (returns, result) = mpsc::channel();
    let (fetching, _began) = mpsc::channel();
    let (_go, wait) = mpsc::channel();
    let rest = Rest {
        began: fetching,
        go: Mutex::new(wait),
    };
    let a = LegacyAdapter::start(
        "legacy:test".into(),
        Arc::new(rest),
        Box::new(Scripted { reading, result }),
    );
    let (tx, rx) = mpsc::channel::<Tagged>();
    a.subscribe(Filter::wave(WAVE), None, tx).unwrap();
    reads.recv_timeout(PATIENCE).unwrap();
    a.reauthenticate(tok("0xbbb", 2));
    returns.send(last).unwrap();
    returns.send(Ok(Some(Inbound::Reconnected))).unwrap();
    catch_up_of_session(&rx, 1);
    drop(returns);
}

#[test]
fn a_drop_just_read_is_not_delivered_after_an_account_change() {
    let drop = DropRecord::from_api(WAVE, &drop_json("d5")).unwrap();
    change_during_a_read(Ok(Some(Inbound::Drop {
        wave_id: WAVE.into(),
        drop: Box::new(drop),
        prev_serial: None,
    })));
}

#[test]
fn a_refused_link_delivers_again_after_an_account_change() {
    change_during_a_read(Err("the server refused the access token".into()));
}
