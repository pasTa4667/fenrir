//! The response cache end to end (SPEC-daemon §11, SPEC-pipeline §3a): a repeated question
//! reaches the upstream once, and `size = 0` turns the cache off.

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
use tokio::net::UdpSocket;
use tokio::time::timeout;

async fn start(upstream: SocketAddr, cache_size: usize) -> UdpSocket {
    let config = Config::from_toml(&format!(
        r#"
        [server]
        listen = ["127.0.0.1:0"]
        [upstream]
        servers = ["{upstream}"]
        [cache]
        size = {cache_size}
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
async fn a_repeated_question_reaches_the_upstream_once() {
    let fake = FakeUpstream::start().await;
    let client = start(fake.addr(), 1 << 20).await;
    let first = ask(&client, &QueryBuilder::new("example.com", 1).id(1).build()).await;
    let second = ask(&client, &QueryBuilder::new("Example.Com", 1).id(2).build()).await;
    assert_eq!(fake.received().len(), 1);
    assert_eq!(second.metadata.id, 2);
    assert_eq!(second.metadata.response_code, ResponseCode::NoError);
    assert_eq!(second.queries[0].name().to_ascii(), "Example.Com.");
    assert_eq!(second.answers[0].data, first.answers[0].data);
    assert!(second.answers[0].ttl <= first.answers[0].ttl);
}

#[tokio::test(flavor = "local")]
async fn size_zero_turns_the_cache_off() {
    let fake = FakeUpstream::start().await;
    let client = start(fake.addr(), 0).await;
    for id in [1, 2] {
        ask(&client, &QueryBuilder::new("example.com", 1).id(id).build()).await;
    }
    assert_eq!(fake.received().len(), 2);
}

#[tokio::test(flavor = "local")]
async fn a_large_cached_answer_still_truncates_over_udp() {
    let fake = FakeUpstream::start().await;
    fake.script("big.test", Script::Truncate);
    let client = start(fake.addr(), 1 << 20).await;
    // The first UDP query fetches the full answer over TCP upstream and caches it.
    let q = QueryBuilder::new("big.test", 16).edns(1232, false);
    let first = ask(&client, &q.clone().id(1).build()).await;
    assert!(first.metadata.truncation);
    // The cached copy is too large for UDP too: TC again, and no new upstream query.
    let second = ask(&client, &q.id(2).build()).await;
    assert!(second.metadata.truncation && second.answers.is_empty());
    let protocols: Vec<bool> = fake.received().iter().map(|r| r.tcp).collect();
    assert_eq!(protocols, [false, true]);
}
