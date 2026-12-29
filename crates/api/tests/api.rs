//! The token check and the limits (SPEC-api §7, §10), over real connections.

#![allow(clippy::unwrap_used, reason = "test helpers: a panic is a failed test")]

use std::net::SocketAddr;
use std::time::Duration;

use fenrir_api::{Edit, Request, serve};
use fenrir_store::Managed;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

const TOKEN: &str = "0123456789abcdef";

/// Every route. A new one must be added here, so that its token check is tested.
const ROUTES: [(&str, &str); 8] = [
    ("GET", "/api/status"),
    ("GET", "/api/state"),
    ("POST", "/api/edit"),
    ("POST", "/api/gravity"),
    ("POST", "/api/blocking"),
    ("GET", "/api/explain"),
    ("GET", "/api/log"),
    ("GET", "/api/history"),
];

/// The API with a daemon that only knows the empty state; `queue` requests may wait.
async fn start(queue: usize) -> (SocketAddr, mpsc::Receiver<Request>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (requests, inbox) = mpsc::channel(queue);
    tokio::task::spawn_local(serve(listener, TOKEN.into(), requests));
    (addr, inbox)
}

fn answer(mut inbox: mpsc::Receiver<Request>) {
    tokio::task::spawn_local(async move {
        while let Some(request) = inbox.recv().await {
            match request {
                Request::State(reply) => drop(reply.send(Ok(Managed::default()))),
                Request::Edit(Edit::RemoveGroup { .. }, reply) => {
                    let conflict = fenrir_api::Error::new(409, "still \"used\"");
                    drop(reply.send(Err(conflict)));
                }
                Request::Edit(_, reply) => drop(reply.send(Ok(true))),
                _ => {}
            }
        }
    });
}

/// Sends one request and returns the status code and the body.
async fn send(addr: SocketAddr, line: &str, token: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let authorization = match token {
        "" => String::new(),
        token => format!("Authorization: {token}\r\n"),
    };
    let request = format!(
        "{line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\n\
         {authorization}Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    // The server may answer and close before it has read a body that's too large.
    let _ = stream.write_all(request.as_bytes()).await;
    let mut reply = Vec::new();
    let _ = stream.read_to_end(&mut reply).await;
    let reply = String::from_utf8(reply).unwrap();
    let status = reply.split(' ').nth(1).unwrap_or("0").parse().unwrap();
    let body = reply.split_once("\r\n\r\n").map_or("", |r| r.1);
    (status, body.to_owned())
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

#[tokio::test(flavor = "local")]
async fn every_route_needs_the_token() {
    let (addr, inbox) = start(4).await;
    answer(inbox);
    let old = format!("Bearer {}", "f".repeat(TOKEN.len()));
    let (prefix, longer) = (&bearer()[..15], format!("{}0", bearer()));
    let basic = format!("Basic {TOKEN}");
    for (method, path) in ROUTES
        .into_iter()
        .chain([("GET", "/"), ("GET", "/api/none")])
    {
        for token in ["", "Bearer ", &old, prefix, &longer, &basic, TOKEN] {
            let reply = send(addr, &format!("{method} {path}"), token, "{}").await;
            let refused = (401, r#"{"error":"no valid token"}"#.into());
            assert_eq!(reply, refused, "{method} {path} with {token:?}");
        }
    }
    // With it, the same paths get past the check.
    let (status, body) = send(addr, "GET /api/state", &bearer(), "").await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Managed>(&body).unwrap(),
        Managed::default()
    );
    assert_eq!(send(addr, "GET /api/none", &bearer(), "").await.0, 404);
}

#[tokio::test(flavor = "local")]
async fn edits_are_json_and_errors_carry_a_text() {
    let (addr, inbox) = start(4).await;
    answer(inbox);
    let edit = async |body: &str| send(addr, "POST /api/edit", &bearer(), body).await;
    let rule = r#"{"set_rule":{"kind":1,"name":"a.test","groups":1}}"#;
    assert_eq!(edit(rule).await, (200, r#"{"changed":true}"#.into()));
    let refused = edit(r#"{"remove_group":{"id":1}}"#).await;
    assert_eq!(refused, (409, r#"{"error":"still \"used\""}"#.into()));
    for bad in [
        "",
        "{",
        r#"{"drop_tables":{}}"#,
        r#"{"remove_group":{"id":1,"x":2}}"#,
    ] {
        let (status, text) = edit(bad).await;
        assert!(
            (400..500).contains(&status) && !text.is_empty(),
            "{bad:?}: {status}"
        );
    }
}

#[tokio::test(flavor = "local")]
async fn bodies_and_waiting_requests_are_limited() {
    let (addr, inbox) = start(1).await;
    let huge = " ".repeat(64 * 1024 + 1);
    assert_eq!(send(addr, "POST /api/edit", &bearer(), &huge).await.0, 413);

    // Nobody answers: the first request waits, the second finds the queue full.
    let token = bearer();
    let waiting = async { send(addr, "GET /api/state", &token, "").await };
    let second = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let reply = send(addr, "GET /api/state", &token, "").await;
        // The daemon stops: whoever waits gets an answer too.
        drop(inbox);
        reply
    };
    let (first, second) = tokio::join!(waiting, second);
    assert_eq!((first.0, second.0), (503, 503));
}

#[tokio::test(flavor = "local")]
async fn connections_are_limited_in_number_and_lifetime() {
    let (addr, inbox) = start(4).await;
    answer(inbox);
    // 15 idle connections, and one whose headers arrive byte by byte.
    let mut idle = Vec::new();
    for _ in 0..15 {
        idle.push(TcpStream::connect(addr).await.unwrap());
    }
    let (mut read, mut write) = TcpStream::connect(addr).await.unwrap().into_split();
    let slow = tokio::task::spawn_local(async move {
        for byte in b"GET /api/state HTTP/1.1\r\n"
            .iter()
            .chain([b'x'; 9999].iter())
        {
            if write.write_all(&[*byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let token = bearer();
    let mut waiting = std::pin::pin!(send(addr, "GET /api/state", &token, ""));
    let early = tokio::time::timeout(Duration::from_millis(200), &mut waiting).await;
    assert!(early.is_err(), "the 17th connection must wait");

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    // All 16 have ended, and the 17th gets its turn.
    let mut end = [0; 64];
    let end = tokio::time::timeout(Duration::from_secs(5), read.read(&mut end));
    assert!(matches!(end.await.unwrap(), Ok(0) | Err(_)));
    for mut stream in idle {
        assert!(matches!(stream.read(&mut [0; 1]).await, Ok(0) | Err(_)));
    }
    assert_eq!(waiting.await.0, 200);
    slow.abort();
}
