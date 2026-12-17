//! Client ACL on the wire (SPEC-dns-server §4 rule 3, §8, §11 M1.21; ADR-007).
//!
//! The ACL under test has no interfaces and refuses loopback, so the test client on
//! 127.0.0.1 is an outsider.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

mod common;

use std::io;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use common::{State, TestHandler};
use fenrir_dns_server::{ClientAcl, InterfaceSource, IpNet, Server, ServerOptions};
use fenrir_testkit::QueryBuilder;
use hickory_proto::op::{Message, ResponseCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

struct NoInterfaces;

impl InterfaceSource for NoInterfaces {
    fn subnets(&self) -> io::Result<Vec<IpNet>> {
        Ok(Vec::new())
    }
}

fn acl(extra: &[&str]) -> ClientAcl {
    let extra = extra.iter().map(|s| s.parse().unwrap()).collect();
    ClientAcl::new(extra, Box::new(NoInterfaces))
        .unwrap()
        .deny_loopback()
}

/// A server with `acl`, its UDP and TCP addresses, and the handler state.
fn start(acl: ClientAcl) -> (Server<TestHandler>, Rc<State>, SocketAddr, SocketAddr) {
    let state = Rc::new(State::default());
    let server = Server::with_acl(
        TestHandler(Rc::clone(&state)),
        ServerOptions::default(),
        acl,
    );
    let udp = server.bind_udp("127.0.0.1:0".parse().unwrap()).unwrap();
    let tcp = server.bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
    let addrs = (udp.local_addr(), tcp.local_addr());
    tokio::task::spawn_local(udp.run());
    tokio::task::spawn_local(tcp.run());
    (server, state, addrs.0, addrs.1)
}

async fn udp_client(addr: SocketAddr) -> UdpSocket {
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(addr).await.unwrap();
    client
}

async fn recv(client: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0; 4096];
    let len = timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .expect("no reply within 5 s")
        .unwrap();
    buf.truncate(len);
    buf
}

#[tokio::test(flavor = "local")]
async fn denied_udp_client_gets_refused_no_larger_than_its_query() {
    let (server, state, udp, _) = start(acl(&[]));
    let client = udp_client(udp).await;
    let queries = [
        QueryBuilder::new("example.com", 1).id(1).build(),
        QueryBuilder::new("example.com", 1)
            .id(2)
            .edns(1232, true)
            .build(),
    ];
    for query in queries {
        client.send(&query).await.unwrap();
        let reply = recv(&client).await;
        assert!(
            reply.len() <= query.len(),
            "{} > {}",
            reply.len(),
            query.len()
        );
        let m = Message::from_vec(&reply).unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);
        assert_eq!(m.metadata.id.to_be_bytes(), [query[0], query[1]]);
    }
    assert_eq!(
        state.calls.get(),
        0,
        "the handler never runs for a denied client"
    );
    assert_eq!(server.stats().refused, 2);
}

#[tokio::test(flavor = "local")]
async fn denied_client_malformed_query_gets_nothing() {
    let (_, state, udp, _) = start(acl(&[]));
    let client = udp_client(udp).await;
    client
        .send(&[0x42, 0x42, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a'])
        .await
        .unwrap();
    // The next datagram is the probe's REFUSED, not a FORMERR for the garbage.
    client
        .send(&QueryBuilder::new("probe.test", 1).id(0xbeef).build())
        .await
        .unwrap();
    let m = Message::from_vec(&recv(&client).await).unwrap();
    assert_eq!(m.metadata.id, 0xbeef);
    assert_eq!(state.calls.get(), 0);
}

#[tokio::test(flavor = "local")]
async fn denied_tcp_client_gets_refused_then_closed() {
    let (_, state, _, tcp) = start(acl(&[]));
    let mut s = TcpStream::connect(tcp).await.unwrap();
    let q = QueryBuilder::new("example.com", 1).id(7).build();
    let mut frame = u16::try_from(q.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(&q);
    s.write_all(&frame).await.unwrap();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), s.read_to_end(&mut rest))
        .await
        .expect("connection not closed")
        .unwrap();
    let m = Message::from_vec(&rest[2..]).unwrap();
    assert_eq!(
        (m.metadata.id, m.metadata.response_code),
        (7, ResponseCode::Refused)
    );
    assert_eq!(state.calls.get(), 0);
}

#[tokio::test(flavor = "local")]
async fn extra_networks_are_allowed() {
    let (_, state, udp, _) = start(acl(&["127.0.0.0/8"]));
    let client = udp_client(udp).await;
    client
        .send(&QueryBuilder::new("example.com", 1).id(9).build())
        .await
        .unwrap();
    let m = Message::from_vec(&recv(&client).await).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert_eq!(state.calls.get(), 1);
}
