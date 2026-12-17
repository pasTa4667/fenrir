//! Replies leave from the address the query arrived on (SPEC-dns-server §7, §11 M1.20).
//!
//! The client socket is `connect()`ed to the address it queried, so the kernel drops a
//! reply from any other source address: a reply arrives only if its source is right.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

mod common;

use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use common::{State, TestHandler};
use fenrir_dns_server::{Server, ServerOptions};
use fenrir_testkit::QueryBuilder;
use hickory_proto::op::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// Binds a UDP listener on `bind`, sends a query from `from` to `to` (on the listener's
/// port) and returns the reply's ID and the `Request.local` the handler saw.
async fn ask_udp(bind: &str, from: &str, to: &str) -> (u16, Option<IpAddr>) {
    let state = Rc::new(State::default());
    let server = Server::new(TestHandler(Rc::clone(&state)), ServerOptions::default());
    let listener = server.bind_udp(bind.parse().unwrap()).unwrap();
    let port = listener.local_addr().port();
    tokio::task::spawn_local(listener.run());
    let client = UdpSocket::bind(from).await.unwrap();
    let to: IpAddr = to.parse().unwrap();
    client.connect(SocketAddr::new(to, port)).await.unwrap();
    client
        .send(&QueryBuilder::new("a.test", 1).id(0x5151).build())
        .await
        .unwrap();
    let mut buf = vec![0; 4096];
    let len = timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .expect("no reply from the queried address within 5 s")
        .unwrap();
    let id = Message::from_vec(&buf[..len]).unwrap().metadata.id;
    (id, state.local.get())
}

fn has_v6_loopback() -> bool {
    std::net::UdpSocket::bind("[::1]:0").is_ok()
}

#[tokio::test(flavor = "local")]
async fn wildcard_v4_replies_from_the_arrival_address() {
    let (id, local) = ask_udp("0.0.0.0:0", "127.0.0.1:0", "127.0.0.1").await;
    assert_eq!(id, 0x5151);
    assert_eq!(local, Some("127.0.0.1".parse().unwrap()));
}

#[tokio::test(flavor = "local")]
async fn wildcard_v6_replies_from_the_arrival_address() {
    if !has_v6_loopback() {
        eprintln!("skipped: can't bind [::1]");
        return;
    }
    let (id, local) = ask_udp("[::]:0", "[::1]:0", "::1").await;
    assert_eq!(id, 0x5151);
    assert_eq!(local, Some("::1".parse().unwrap()));
}

#[tokio::test(flavor = "local")]
async fn specific_address_takes_the_same_path() {
    let (id, local) = ask_udp("127.0.0.1:0", "127.0.0.1:0", "127.0.0.1").await;
    assert_eq!(id, 0x5151);
    assert_eq!(local, Some("127.0.0.1".parse().unwrap()));
}

/// Linux routes all of 127.0.0.0/8 to `lo`. Without pktinfo the reply to a 127.0.0.1 client
/// would leave from 127.0.0.1, and the client, connected to 127.0.0.2, would drop it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "local")]
async fn second_loopback_address_gets_its_reply_from_itself() {
    let (id, local) = ask_udp("0.0.0.0:0", "127.0.0.1:0", "127.0.0.2").await;
    assert_eq!(id, 0x5151);
    assert_eq!(local, Some("127.0.0.2".parse().unwrap()));
}

#[tokio::test(flavor = "local")]
async fn tcp_local_is_the_connected_address() {
    let state = Rc::new(State::default());
    let server = Server::new(TestHandler(Rc::clone(&state)), ServerOptions::default());
    let listener = server.bind_tcp("0.0.0.0:0".parse().unwrap()).unwrap();
    let port = listener.local_addr().port();
    tokio::task::spawn_local(listener.run());
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let q = QueryBuilder::new("a.test", 1).build();
    let mut frame = u16::try_from(q.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&q);
    s.write_all(&frame).await.unwrap();
    let mut len = [0; 2];
    timeout(Duration::from_secs(5), s.read_exact(&mut len))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(state.local.get(), Some("127.0.0.1".parse().unwrap()));
}
