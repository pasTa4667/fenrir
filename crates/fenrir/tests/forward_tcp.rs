//! The daemon end to end over TCP: in-process, loopback, `FakeUpstream` (SPEC-daemon §8).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

use std::net::SocketAddr;
use std::time::Duration;

use fenrir::{Config, Daemon};
use fenrir_testkit::{FakeUpstream, QueryBuilder};
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::A;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// A running daemon on `127.0.0.1:0` forwarding to `upstream`; returns its TCP address.
async fn start(upstream: SocketAddr) -> SocketAddr {
    let config = Config::from_toml(&format!(
        "[server]\nlisten = [\"127.0.0.1:0\"]\n[upstream]\nservers = [\"{upstream}\"]"
    ))
    .unwrap();
    let daemon = Daemon::bind(&config).unwrap();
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
