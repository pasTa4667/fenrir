//! The daemon end to end over TCP: in-process, loopback, `FakeUpstream` (SPEC-daemon §8).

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
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// A running daemon on `127.0.0.1:0` forwarding to `upstream`; returns its TCP address.
/// The cache is off: these tests count what reaches the upstream per client query.
async fn start(upstream: SocketAddr) -> SocketAddr {
    let config = Config::from_toml(&format!(
        "[server]\nlisten = [\"127.0.0.1:0\"]\n[upstream]\nservers = [\"{upstream}\"]\n[cache]\nsize = 0"
    ))
    .unwrap();
    let daemon = common::bind(&config).await.unwrap();
    let addr = daemon.tcp_addrs()[0];
    assert_eq!(daemon.udp_addrs()[0], addr, "UDP and TCP share the port");
    tokio::task::spawn_local(daemon.run());
    addr
}

/// Sends one length-prefixed query and reads the length-prefixed reply.
async fn ask_tcp(stream: &mut TcpStream, query: &[u8]) -> Message {
    let mut frame = u16::try_from(query.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(query);
    stream.write_all(&frame).await.unwrap();
    timeout(Duration::from_secs(5), async {
        let mut len = [0; 2];
        stream.read_exact(&mut len).await.unwrap();
        let mut body = vec![0; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut body).await.unwrap();
        Message::from_vec(&body).unwrap()
    })
    .await
    .expect("no reply within 5 s")
}

#[tokio::test(flavor = "local")]
async fn answers_over_tcp() {
    let fake = FakeUpstream::start().await;
    let mut stream = TcpStream::connect(start(fake.addr()).await).await.unwrap();
    for id in [1, 2] {
        let q = QueryBuilder::new("Example.com", 1).id(id).build();
        let reply = ask_tcp(&mut stream, &q).await;
        assert_eq!(reply.metadata.id, id);
        assert_eq!(reply.queries[0].name().to_ascii(), "Example.com.");
        assert_eq!(reply.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    }
}

#[tokio::test(flavor = "local")]
async fn large_answer_needs_tcp_on_both_legs() {
    let fake = FakeUpstream::start().await;
    fake.script("big.test", Script::Truncate);
    let addr = start(fake.addr()).await;
    // Over UDP the client gets TC=1 (the answer is > 2,000 bytes) ...
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(addr).await.unwrap();
    udp.send(
        &QueryBuilder::new("big.test", 16)
            .id(8)
            .edns(1232, false)
            .build(),
    )
    .await
    .unwrap();
    let mut buf = vec![0; 65_535];
    let len = timeout(Duration::from_secs(5), udp.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let truncated = Message::from_vec(&buf[..len]).unwrap();
    assert!(truncated.metadata.truncation && truncated.answers.is_empty());
    // ... and retries over TCP, like `dig` does, to get all of it.
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let full = ask_tcp(&mut tcp, &QueryBuilder::new("big.test", 16).id(9).build()).await;
    assert_eq!(full.metadata.id, 9);
    assert!(!full.metadata.truncation);
    assert!(
        full.answers
            .iter()
            .any(|r| r.record_type() == RecordType::TXT)
    );
    // Upstream saw UDP, then TCP (TC fallback), for each client query.
    let protocols: Vec<bool> = fake.received().iter().map(|r| r.tcp).collect();
    assert_eq!(protocols, [false, true, false, true]);
}
