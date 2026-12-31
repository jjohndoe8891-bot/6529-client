//! Token rotation through the `LegacyAdapter`: a fresh token reaches the
//! socket, and after the server refused a token the link waits, failed, for
//! a newer one instead of ending.

use client_core::api::{Api, ApiError, DropRecord, Nonce, Page, Session};
use client_core::transport::{Inbound, Transport as FrameSource};
use client_transport::legacy::{LegacyAdapter, LegacyRest, LegacySocket};
use client_transport::model::LinkStatus;
use client_transport::ports::Transport;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct NoRest;

impl Api for NoRest {
    fn wave_drops(&self, _: &str, _: Page) -> Result<Vec<DropRecord>, ApiError> {
        Ok(Vec::new())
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

impl LegacyRest for NoRest {
    fn send(&self, _: &str, _: &str, _: &serde_json::Value) -> Result<serde_json::Value, ApiError> {
        unreachable!()
    }
}

/// A socket whose server refuses the first token it is given.
#[derive(Clone, Default)]
struct Refusing(Arc<Mutex<Vec<String>>>);

impl FrameSource for Refusing {
    fn subscribe(&mut self, _: Option<&str>) -> Result<(), String> {
        Ok(())
    }
    fn next(&mut self, t: Duration) -> Result<Option<Inbound>, String> {
        std::thread::sleep(t.min(Duration::from_millis(5)));
        // Refused until a token arrives.
        if self.0.lock().unwrap().is_empty() {
            return Err("the server refused the access token".into());
        }
        Ok(None)
    }
}

impl LegacySocket for Refusing {
    fn send_typing(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn kill(&mut self) {}
    fn is_connected(&self) -> bool {
        !self.0.lock().unwrap().is_empty()
    }
    fn reauthenticate(&mut self, token: String) {
        self.0.lock().unwrap().push(token);
    }
}

fn wait(a: &LegacyAdapter, want: impl Fn(&LinkStatus) -> bool) -> LinkStatus {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        let s = a.status();
        if want(&s) || Instant::now() > end {
            return s;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Without it the adapter would take the first renewal for another account.
#[test]
fn the_live_socket_says_whose_token_it_uses() {
    use client_core::ws::{Purpose, WsOptions, WsTransport};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut ws = tungstenite::accept(stream).unwrap();
        assert!(ws.read().unwrap().to_string().contains("AUTHENTICATE"));
        ws.send(tungstenite::Message::text(r#"{"type":"AUTHENTICATED"}"#))
            .unwrap();
        // Open until the client goes.
        let _ = ws.read();
    });
    let opts = WsOptions::new(&url, Some("first".into()), Purpose::App);
    let socket: Box<dyn LegacySocket> = Box::new(WsTransport::connect(opts).unwrap());
    assert_eq!(
        socket.identity(),
        Some(client_core::session::identity_key(Some("first")))
    );
    drop(socket);
    server.join().unwrap();
}

#[test]
fn a_refused_link_waits_for_a_newer_token() {
    let socket = Refusing::default();
    let a = LegacyAdapter::start(
        "legacy:test".into(),
        Arc::new(NoRest),
        Box::new(socket.clone()),
    );
    let s = wait(&a, |s| matches!(s, LinkStatus::Failed(_)));
    assert!(matches!(s, LinkStatus::Failed(_)), "{s:?}");
    a.reauthenticate("fresh-token".into());
    let s = wait(&a, |s| *s == LinkStatus::Open);
    assert_eq!(s, LinkStatus::Open);
    assert_eq!(*socket.0.lock().unwrap(), ["fresh-token"]);
    // A rotation on a live link reaches the socket too.
    a.reauthenticate("rotated".into());
    let end = Instant::now() + Duration::from_secs(5);
    while socket.0.lock().unwrap().len() < 2 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(*socket.0.lock().unwrap(), ["fresh-token", "rotated"]);
}
