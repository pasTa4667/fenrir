//! `DohTransport` against a real TLS and HTTP/2 server on loopback (SPEC-encrypted-upstream).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers: a panic is a failed test"
)]

use std::cell::Cell;
use std::net::{Ipv4Addr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_encrypted_upstream::{DohTransport, is_doh_url};
use fenrir_testkit::{Cert, DohScript, FakeDoh, QueryBuilder};
use fenrir_upstream::{Transport, UpstreamError};
use hickory_proto::op::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn key(name: &str) -> QueryKey {
    QueryView::parse(&QueryBuilder::new(name, 1).build())
        .unwrap()
        .key()
}

fn transport(server: &FakeDoh) -> DohTransport {
    DohTransport::new(&server.url(), LOOPBACK.into(), &[FakeDoh::ca()]).unwrap()
}

/// One exchange with this many milliseconds to spend.
async fn ask(doh: &DohTransport, name: &str, ms: u64) -> Result<Message, UpstreamError> {
    let mut reply = vec![1, 2, 3];
    let deadline = Instant::now() + Duration::from_millis(ms);
    let result = doh
        .exchange(&mut [], &key(name), deadline, &mut reply)
        .await;
    if result.is_err() {
        assert!(reply.is_empty());
    }
    result.map(|()| Message::from_vec(&reply).unwrap())
}

fn is_tls(result: Result<Message, UpstreamError>, reason: &str) {
    match result {
        Err(UpstreamError::Tls(text)) => assert!(text.contains(reason), "{text}"),
        other => panic!("expected a TLS error about {reason:?}, got {other:?}"),
    }
}

#[tokio::test(flavor = "local")]
async fn concurrent_queries_share_one_connection() {
    let server = FakeDoh::start().await;
    let doh = Rc::new(transport(&server));
    server.script("n3.test", DohScript::Delay(Duration::from_millis(100)));
    let tasks: Vec<_> = (0..30)
        .map(|i| {
            let doh = doh.clone();
            tokio::task::spawn_local(async move {
                let name = format!("n{i}.test");
                let reply = ask(&doh, &name, 5000).await.unwrap();
                assert_eq!(reply.queries[0].name().to_ascii(), format!("{name}."));
                assert_eq!(reply.answers[0].data.to_string(), "192.0.2.1");
                // The server pads its answers; the cache must not see that.
                assert!(reply.edns.unwrap().options().as_ref().is_empty());
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(server.connections(), 1);
    let received = server.received();
    assert_eq!(received.len(), 30);
    for query in received {
        assert_eq!(
            (query.len(), &query[..2]),
            (128, &[0, 0][..]),
            "padded, ID 0"
        );
    }
}

#[tokio::test(flavor = "local")]
async fn anything_but_a_matching_dns_message_is_malformed() {
    let server = FakeDoh::start().await;
    let doh = transport(&server);
    for script in [
        DohScript::Status(500),
        DohScript::Status(204),
        DohScript::ContentType("text/html"),
        DohScript::Length(30),
        DohScript::Length(70_000),
        DohScript::WrongQuestion,
        DohScript::Redirect,
    ] {
        server.script("bad.test", script);
        let asked = server.received().len();
        let result = ask(&doh, "bad.test", 5000).await;
        assert_eq!(result, Err(UpstreamError::Malformed), "{script:?}");
        assert_eq!(
            server.received().len(),
            asked + 1,
            "redirects aren't followed"
        );
    }
    assert!(ask(&doh, "good.test", 5000).await.is_ok());
    assert_eq!(server.connections(), 1);
}

#[tokio::test(flavor = "local")]
async fn age_is_subtracted_from_the_ttl() {
    let server = FakeDoh::start().await;
    let doh = transport(&server);
    for (age, ttl) in [(0, 300), (120, 180), (301, 0)] {
        server.script("old.test", DohScript::Age(age));
        let reply = ask(&doh, "old.test", 5000).await.unwrap();
        assert_eq!(reply.answers[0].ttl, ttl);
    }
}

#[tokio::test(flavor = "local")]
async fn a_bad_certificate_gets_no_query() {
    let server = FakeDoh::start().await;
    let doh = transport(&server);
    for (cert, reason) in [
        (Cert::Expired, "has expired"),
        (Cert::OtherName, "another name"),
        (Cert::Early, "check this machine's clock"),
    ] {
        server.set_cert(cert);
        is_tls(ask(&doh, "secret.test", 5000).await, reason);
    }
    let other_ca = include_bytes!("../../gravity/tests/fixtures/ca.der").to_vec();
    server.set_cert(Cert::Valid);
    let stranger = DohTransport::new(&server.url(), LOOPBACK.into(), &[other_ca]).unwrap();
    is_tls(ask(&stranger, "secret.test", 5000).await, "isn't trusted");
    // The system doesn't know the test CA either.
    let system = DohTransport::new(&server.url(), LOOPBACK.into(), &[]);
    if let Ok(system) = system {
        let result = ask(&system, "secret.test", 5000).await;
        assert!(matches!(result, Err(UpstreamError::Tls(_))), "{result:?}");
    }
    assert!(server.received().is_empty());

    // The clock is right again, or the certificate renewed: no restart needed.
    assert!(ask(&doh, "open.test", 5000).await.is_ok());
}

#[tokio::test(flavor = "local")]
async fn a_plaintext_server_gets_no_query() {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let url = format!(
        "https://localhost:{}/",
        listener.local_addr().unwrap().port()
    );
    let server = tokio::task::spawn_local(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await
            .unwrap();
        let mut seen = Vec::new();
        let _ = stream.read_to_end(&mut seen).await;
        seen
    });
    let doh = DohTransport::new(&url, LOOPBACK.into(), &[FakeDoh::ca()]).unwrap();
    is_tls(ask(&doh, "secret.test", 5000).await, "handshake failed");
    let seen = server.await.unwrap();
    assert!(!seen.windows(6).any(|w| w == b"secret"));
}

#[tokio::test(flavor = "local")]
async fn a_handshake_outlives_the_attempts_that_wait_for_it() {
    let server = FakeDoh::start().await;
    server.set_handshake_delay(Duration::from_millis(500));
    let doh = transport(&server);
    let start = Instant::now();
    let mut timeouts = 0;
    while let Err(error) = ask(&doh, "slow.test", 100).await {
        assert_eq!(error, UpstreamError::Timeout);
        timeouts += 1;
        assert!(start.elapsed() < Duration::from_secs(5));
    }
    assert!((3..=8).contains(&timeouts), "{timeouts}");
    assert_eq!(server.connections(), 1);
}

#[tokio::test(flavor = "local")]
async fn a_slow_answer_and_a_silent_server_time_out() {
    let server = FakeDoh::start().await;
    let doh = transport(&server);
    server.script("slow.test", DohScript::Delay(Duration::from_secs(60)));
    assert_eq!(
        ask(&doh, "slow.test", 200).await,
        Err(UpstreamError::Timeout)
    );
    // The connection is fine; other queries go on.
    assert!(ask(&doh, "fast.test", 5000).await.is_ok());

    let silent = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let url = format!("https://localhost:{}/", silent.local_addr().unwrap().port());
    let doh = DohTransport::new(&url, LOOPBACK.into(), &[FakeDoh::ca()]).unwrap();
    assert_eq!(ask(&doh, "a.test", 200).await, Err(UpstreamError::Timeout));
    drop(silent);
    let result = ask(&doh, "a.test", 11_000).await;
    assert!(matches!(result, Err(UpstreamError::Io(_))), "{result:?}");
}

#[tokio::test(flavor = "local")]
async fn a_connection_closed_while_idle_is_replaced_without_an_error() {
    let server = FakeDoh::start().await;
    let doh = transport(&server);
    for round in 1..=3 {
        assert!(ask(&doh, "a.test", 5000).await.is_ok(), "round {round}");
        assert_eq!(server.connections(), round);
        server.close_connections();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Forwards connections to `server`. Once `frozen`, the existing ones carry nothing any more, but
/// stay open: what a router does that forgot them.
async fn proxy(server: SocketAddr, frozen: Rc<Cell<usize>>) -> SocketAddr {
    async fn copy(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        dead: impl Fn() -> bool,
    ) {
        let mut buffer = [0; 4096];
        while let Ok(n @ 1..) = from.read(&mut buffer).await {
            if dead() {
                std::future::pending::<()>().await;
            }
            to.write_all(&buffer[..n]).await.unwrap();
        }
    }
    let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        for number in 1.. {
            let (client, _) = listener.accept().await.unwrap();
            let server = TcpStream::connect(server).await.unwrap();
            let (client, server) = (client.into_split(), server.into_split());
            for (from, to) in [(client.0, server.1), (server.0, client.1)] {
                let frozen = frozen.clone();
                tokio::task::spawn_local(copy(from, to, move || number <= frozen.get()));
            }
        }
    });
    addr
}

#[tokio::test(flavor = "local")]
async fn a_dead_connection_is_noticed_and_replaced() {
    let server = FakeDoh::start().await;
    let frozen = Rc::new(Cell::new(0));
    let addr = proxy(server.addr(), frozen.clone()).await;
    let url = format!("https://localhost:{}/dns-query", addr.port());
    let doh = DohTransport::new(&url, LOOPBACK.into(), &[FakeDoh::ca()]).unwrap();
    assert!(ask(&doh, "a.test", 5000).await.is_ok());
    frozen.set(1);
    let start = Instant::now();
    while ask(&doh, "a.test", 300).await.is_err() {
        assert!(start.elapsed() < Duration::from_secs(8), "never recovered");
    }
    assert!(
        start.elapsed() > Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(server.connections(), 2);
}

#[test]
fn only_complete_https_urls_are_accepted() {
    for url in ["https://dns.quad9.net/dns-query", "https://9.9.9.9:5053/"] {
        assert!(is_doh_url(url), "{url}");
    }
    for url in [
        "http://dns.quad9.net/dns-query",
        "https://user@dns.quad9.net/",
        "https://dns.quad9.net/?a=b",
        "https://dns.quad9.net/#x",
        "https://",
        "dns.quad9.net",
        "",
    ] {
        assert!(!is_doh_url(url), "{url}");
    }
}
