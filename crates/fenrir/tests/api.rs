//! The API of the real binary (ADR-009, SPEC-api §7).

#![allow(clippy::unwrap_used, reason = "test helpers: a panic is a failed test")]

mod common;

use std::os::unix::fs::PermissionsExt;

use common::{Fenrir, ask, temp_dir};
use fenrir_testkit::FakeUpstream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn status(fenrir: &Fenrir, token: &str) -> String {
    let mut stream = TcpStream::connect(fenrir.api).await.unwrap();
    let request = format!(
        "GET /api/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
         Authorization: Bearer {token}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    reply
}

#[tokio::test(flavor = "local")]
async fn the_token_is_private_and_new_at_each_start() {
    let upstream = FakeUpstream::start().await;
    let fenrir = Fenrir::start(temp_dir("api-token"), upstream.addr(), "").await;
    let old = fenrir.token();
    assert_eq!(old.len(), 64);
    let mode = |f: &Fenrir| {
        std::fs::metadata(f.dir.join("cli.token"))
            .unwrap()
            .permissions()
    };
    assert_eq!(mode(&fenrir).mode() & 0o777, 0o600);
    let reply = status(&fenrir, &old).await;
    assert!(
        reply.starts_with("HTTP/1.1 200") && reply.contains("uptime_secs"),
        "{reply}"
    );
    // Loopback only: no other address of this machine has the port.
    let elsewhere = std::net::TcpStream::connect(("::1", fenrir.api.port()));
    assert!(elsewhere.is_err());

    let dir = fenrir.stop().await;
    std::fs::set_permissions(dir.join("cli.token"), PermissionsExt::from_mode(0o644)).unwrap();
    let fenrir = Fenrir::start(dir, upstream.addr(), "").await;
    assert_ne!(fenrir.token(), old);
    assert_eq!(mode(&fenrir).mode() & 0o777, 0o600);
    assert!(status(&fenrir, &old).await.starts_with("HTTP/1.1 401"));
}

#[tokio::test(flavor = "local")]
async fn dns_keeps_answering_while_the_api_is_at_its_limits() {
    let upstream = FakeUpstream::start().await;
    let fenrir = Fenrir::start(temp_dir("api-limits"), upstream.addr(), "").await;
    let mut connections = Vec::new();
    for _ in 0..40 {
        let mut stream = TcpStream::connect(fenrir.api).await.unwrap();
        stream
            .write_all(b"GET /api/status HTTP/1.1\r\nX: ")
            .await
            .unwrap();
        connections.push(stream);
    }
    for i in 0..100 {
        assert_eq!(ask(fenrir.dns, &format!("n{i}.test")).await, "192.0.2.1");
    }
    // Neither do 40 open connections hold up the shutdown.
    fenrir.stop().await;
}
