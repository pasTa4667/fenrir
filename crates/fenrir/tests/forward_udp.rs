//! The daemon end to end over UDP: in-process, loopback, `FakeUpstream` (SPEC-daemon §8).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use fenrir::Config;
use fenrir_testkit::{FakeUpstream, QueryBuilder, Script};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::A;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// A running daemon on `127.0.0.1:0` forwarding to `upstream`, and a client socket
/// connected to it.
async fn start(upstream: SocketAddr) -> UdpSocket {
    let config = Config::from_toml(&format!(
        r#"
        [server]
        listen = ["127.0.0.1:0"]
        [upstream]
        servers = ["{upstream}"]
        attempt_timeout_ms = 50
        total_deadline_ms = 150
        "#
    ))
    .unwrap();
    let daemon = common::bind(&config).await.unwrap();
    let addr = daemon.udp_addrs()[0];
    tokio::task::spawn_local(daemon.run());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(addr).await.unwrap();
    client
}

async fn ask(client: &UdpSocket, packet: &[u8]) -> Message {
    client.send(packet).await.unwrap();
    let mut buf = vec![0; 65_535];
    let len = timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .expect("no reply within 5 s")
        .unwrap();
    Message::from_vec(&buf[..len]).unwrap()
}

#[tokio::test(flavor = "local")]
async fn answer_carries_the_client_id_and_case() {
    let fake = FakeUpstream::start().await;
    let client = start(fake.addr()).await;
    let reply = ask(
        &client,
        &QueryBuilder::new("ExAmple.COM", 1).id(0x1a2b).build(),
    )
    .await;
    assert_eq!(reply.metadata.id, 0x1a2b);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.queries[0].name().to_ascii(), "ExAmple.COM.");
    assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    // Upstream saw our rebuilt query, not the client's bytes.
    let sent = Message::from_vec(&fake.received()[0].bytes).unwrap();
    assert_eq!(sent.queries[0].name().to_ascii(), "example.com.");
    assert_ne!(sent.metadata.id, 0x1a2b);
}

#[tokio::test(flavor = "local")]
async fn silent_upstream_gives_servfail() {
    let fake = FakeUpstream::start().await;
    fake.script("silent.test", Script::Silent);
    let client = start(fake.addr()).await;
    let reply = ask(&client, &QueryBuilder::new("silent.test", 1).id(7).build()).await;
    assert_eq!(reply.metadata.id, 7);
    assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    assert!(reply.answers.is_empty());
}

#[tokio::test(flavor = "local")]
async fn garbage_gets_formerr_or_nothing() {
    let fake = FakeUpstream::start().await;
    let client = start(fake.addr()).await;
    // A header and the start of a label: FORMERR echoing the ID.
    let truncated = [0x42, 0x42, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a'];
    let reply = ask(&client, &truncated).await;
    assert_eq!(reply.metadata.id, 0x4242);
    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
    // Too short for a header: dropped, so the next reply is the probe's.
    client.send(&[1, 2, 3, 4, 5]).await.unwrap();
    let probe = ask(
        &client,
        &QueryBuilder::new("probe.test", 1).id(0xbeef).build(),
    )
    .await;
    assert_eq!(probe.metadata.id, 0xbeef);
    assert_eq!(fake.received().len(), 1, "only the probe went upstream");
}

#[tokio::test(flavor = "local")]
async fn notify_gets_notimp() {
    let fake = FakeUpstream::start().await;
    let client = start(fake.addr()).await;
    let mut q = QueryBuilder::new("example.com", 6).id(3).build();
    q[2] = (4 << 3) | (q[2] & 0x87); // opcode NOTIFY
    let reply = ask(&client, &q).await;
    assert_eq!(reply.metadata.response_code, ResponseCode::NotImp);
    assert!(fake.received().is_empty());
}

#[tokio::test(flavor = "local")]
async fn bind_error_names_the_address() {
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap();
    let config = Config::from_toml(&format!("[server]\nlisten = [\"{addr}\"]")).unwrap();
    let e = common::bind(&config).await.err().expect("bind must fail");
    assert!(format!("{e:#}").contains(&addr.to_string()), "{e:#}");
}

#[tokio::test(flavor = "local")]
async fn non_edns_client_gets_no_opt() {
    let fake = FakeUpstream::start().await;
    let client = start(fake.addr()).await;
    let reply = ask(&client, &QueryBuilder::new("example.com", 1).build()).await;
    assert_eq!(reply.answers.len(), 1);
    assert!(reply.edns.is_none() && reply.additionals.is_empty());
    // Upstream was still asked with EDNS (SPEC-upstream §4), and answered with an OPT.
    let sent = Message::from_vec(&fake.received()[0].bytes).unwrap();
    assert!(sent.edns.is_some());
}

#[tokio::test(flavor = "local")]
async fn dnssec_ok_client_gets_an_opt_with_do() {
    let fake = FakeUpstream::start().await;
    let client = start(fake.addr()).await;
    let query = QueryBuilder::new("example.com", 1).edns(4096, true).build();
    let reply = ask(&client, &query).await;
    let edns = reply.edns.as_ref().expect("OPT for an EDNS client");
    assert!(edns.flags().dnssec_ok);
    assert_eq!(
        edns.max_payload(),
        1232,
        "our size, not the client's or upstream's"
    );
    let sent = Message::from_vec(&fake.received()[0].bytes).unwrap();
    assert!(sent.edns.unwrap().flags().dnssec_ok, "DO went upstream");
}

#[tokio::test(flavor = "local")]
async fn identical_concurrent_queries_share_one_upstream_query() {
    let fake = FakeUpstream::start().await;
    // Slower than the clients' sends, faster than start()'s 50 ms attempt timeout.
    fake.script("popular.test", Script::Delay(Duration::from_millis(30)));
    let first = start(fake.addr()).await;
    let addr = first.peer_addr().unwrap();
    let mut clients = vec![first];
    for _ in 0..4 {
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.connect(addr).await.unwrap();
        clients.push(c);
    }
    // Different IDs and letter case: still the same question.
    for (i, c) in clients.iter().enumerate() {
        let name = if i % 2 == 0 {
            "popular.test"
        } else {
            "POPULAR.test"
        };
        let id = u16::try_from(i).unwrap();
        c.send(&QueryBuilder::new(name, 1).id(id).build())
            .await
            .unwrap();
    }
    for (i, c) in clients.iter().enumerate() {
        let mut buf = vec![0; 4096];
        let len = timeout(Duration::from_secs(5), c.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let reply = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(usize::from(reply.metadata.id), i);
        assert_eq!(reply.answers.len(), 1);
    }
    assert_eq!(
        fake.received().len(),
        1,
        "one upstream query for five clients"
    );
}
