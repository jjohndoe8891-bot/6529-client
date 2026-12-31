//! Changing accounts on an open `LegacyAdapter`: what was read for the
//! previous account must not be delivered as the new one's.

use client_core::api::{Api, ApiError, DropRecord, Nonce, Page, Session};
use client_core::ws::{Purpose, WsOptions, WsTransport};
use client_transport::legacy::{LegacyAdapter, LegacyRest};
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

/// Closing is not a change of account.
#[test]
fn a_waiting_drop_is_stored_after_closing() {
    let h = host();
    let mut m = DeliveryManager::new(vec![h.adapter.clone()], None, MemorySink::default());
    m.follow(WAVE).unwrap();
    let frame = serde_json::json!({"type": "DROP_UPDATE", "data": drop_json("d5")});
    h.push.send(frame.to_string()).unwrap();
    until("the drop is handed over", || h.adapter.stats().drops == 1);
    h.adapter.close();
    until("the drop is stored", || {
        m.poll(Duration::from_millis(50));
        m.sink.legacy_count(WAVE) == 1
    });
}

/// An edit of a stored drop waits in the channel while the host switches.
/// History after the cursor would not return it. Returns the stored text.
fn text_after_tokens_for(accounts: &[&str]) -> String {
    let h = host();
    let mut m = DeliveryManager::new(vec![h.adapter.clone()], None, MemorySink::default());
    m.follow(WAVE).unwrap();
    let push = |text: &str| {
        let mut drop = drop_json("d5");
        drop["parts"][0]["content"] = text.into();
        let frame = serde_json::json!({"type": "DROP_UPDATE", "data": drop});
        h.push.send(frame.to_string()).unwrap();
    };
    push("before");
    until("the drop is stored", || {
        m.poll(Duration::from_millis(50));
        m.sink.legacy_count(WAVE) == 1
    });
    push("after");
    until("the edit is handed over", || h.adapter.stats().drops == 2);
    for (i, account) in accounts.iter().enumerate() {
        h.adapter.reauthenticate(tok(account, 2 + i as i64));
    }
    until("the new connection is caught up", || {
        let got = m.poll(Duration::from_millis(50));
        got.iter().any(|d| matches!(d, Delivery::Resynced { .. }))
    });
    m.sink.legacy[WAVE][&5].content.clone()
}

#[test]
fn a_waiting_edit_is_stored_after_switching_there_and_back() {
    assert_eq!(text_after_tokens_for(&["0xbbb", "0xaaa"]), "after");
}

#[test]
fn a_waiting_edit_is_not_stored_after_an_account_change() {
    assert_eq!(text_after_tokens_for(&["0xbbb"]), "before");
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
