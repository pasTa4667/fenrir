//! UDP listener over loopback (SPEC-dns-server §4, §5, §11 M1.9).
//!
//! "Nothing was sent" is checked without timers: after the case under test, a probe query is
//! sent, and the next datagram the client receives must be the probe's reply.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_server::{Handler, Outcome, Request, Server, ServerOptions};
use fenrir_dns_wire::{Rcode, write_error_response};
use fenrir_testkit::{QueryBuilder, query_bytes};
use hickory_proto::op::Edns;
use hickory_proto::op::{Message, ResponseCode};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::timeout;

/// Shared with the test: counts calls, and lets `slow.test` block until released.
#[derive(Default)]
struct State {
    calls: Cell<u32>,
    started: Notify,
    release: Notify,
}

struct TestHandler(Rc<State>);

impl Handler for TestHandler {
    async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome {
        self.0.calls.set(self.0.calls.get() + 1);
        match req.query.qname().as_str() {
            "drop.test" => return Outcome::Drop,
            "short.test" => {
                out.extend_from_slice(&[0; 4]);
                return Outcome::Reply;
            }
            "slow.test" => {
                self.0.started.notify_one();
                self.0.release.notified().await;
            }
            name => {
                if let Some(size) = name
                    .strip_prefix("big")
                    .and_then(|n| n.strip_suffix(".test"))
                {
                    reply_of_size(req, size.parse().unwrap(), out);
                    return Outcome::Reply;
                }
            }
        }
        write_error_response(&req.query, Rcode::NoError, out).unwrap();
        Outcome::Reply
    }
}

/// A NOERROR reply of exactly `size` bytes: header, question, one TXT answer.
fn reply_of_size(req: &Request<'_>, size: usize, out: &mut Vec<u8>) {
    write_error_response(&req.query, Rcode::NoError, out).unwrap();
    out.truncate(req.query.question_end()); // drop any OPT: answers come first
    out[7] = 1; // ANCOUNT
    out[11] = 0; // ARCOUNT
    let rdlen = size - out.len() - 12;
    out.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
    out.extend_from_slice(&u16::try_from(rdlen).unwrap().to_be_bytes());
    let mut left = rdlen;
    while left > 0 {
        let chunk = (left - 1).min(255);
        out.push(u8::try_from(chunk).unwrap());
        out.extend(std::iter::repeat_n(b'x', chunk));
        left -= chunk + 1;
    }
    assert_eq!(out.len(), size);
}

/// `QueryBuilder::new(name, 16).id(id).edns(1232, dnssec_ok)` with the OPT's raw payload size
/// and version patched (hickory would raise a size under 512).
fn edns_query(name: &str, id: u16, size: u16, version: u8) -> Vec<u8> {
    let mut q = QueryBuilder::new(name, 16).id(id).edns(1232, false).build();
    let opt = q.len() - 11; // the OPT has no options: it is the last 11 bytes
    q[opt + 3..opt + 5].copy_from_slice(&size.to_be_bytes());
    q[opt + 6] = version;
    q
}

struct Harness {
    server: Server<TestHandler>,
    state: Rc<State>,
    client: UdpSocket,
}

impl Harness {
    async fn start(bind: SocketAddr, options: ServerOptions) -> Self {
        let state = Rc::new(State::default());
        let server = Server::new(TestHandler(Rc::clone(&state)), options);
        let listener = server.bind_udp(bind).unwrap();
        let addr = listener.local_addr();
        tokio::task::spawn_local(listener.run());
        let client = UdpSocket::bind(SocketAddr::new(bind.ip(), 0))
            .await
            .unwrap();
        client.connect(addr).await.unwrap();
        Self {
            server,
            state,
            client,
        }
    }

    async fn v4() -> Self {
        Self::start("127.0.0.1:0".parse().unwrap(), ServerOptions::default()).await
    }

    async fn recv(&self) -> Message {
        let mut buf = vec![0; 65_535];
        let len = timeout(Duration::from_secs(5), self.client.recv(&mut buf))
            .await
            .expect("no reply within 5 s")
            .unwrap();
        Message::from_vec(&buf[..len]).unwrap()
    }

    async fn ask(&self, packet: &[u8]) -> Message {
        self.client.send(packet).await.unwrap();
        self.recv().await
    }

    /// Waits (≤ 5 s) until the listener has received `n` datagrams.
    async fn wait_received(&self, n: u64) {
        timeout(Duration::from_secs(5), async {
            while self.server.stats().udp_received < n {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("datagrams never arrived");
    }

    /// Asserts nothing was sent for earlier datagrams: the next reply is the probe's.
    async fn assert_silent(&self) {
        let probe = QueryBuilder::new("probe.test", 1).id(0xbeef).build();
        assert_eq!(self.ask(&probe).await.metadata.id, 0xbeef);
    }
}

#[tokio::test(flavor = "local")]
async fn reply_carries_the_query_id_v4() {
    let h = Harness::v4().await;
    let reply = h
        .ask(&QueryBuilder::new("example.com", 1).id(0x1a2b).build())
        .await;
    assert_eq!(reply.metadata.id, 0x1a2b);
    assert_eq!(reply.queries[0].name().to_ascii(), "example.com.");
    assert_eq!(h.server.stats().udp_received, 1);
}

#[tokio::test(flavor = "local")]
async fn reply_carries_the_query_id_v6() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("skipped: can't bind [::1]");
        return;
    }
    let h = Harness::start("[::1]:0".parse().unwrap(), ServerOptions::default()).await;
    let reply = h
        .ask(&QueryBuilder::new("example.com", 28).id(0x77c0).build())
        .await;
    assert_eq!(reply.metadata.id, 0x77c0);
}

#[tokio::test(flavor = "local")]
async fn slow_handler_does_not_block_a_second_query() {
    let h = Harness::v4().await;
    h.client
        .send(&QueryBuilder::new("slow.test", 1).id(1).build())
        .await
        .unwrap();
    h.state.started.notified().await;
    assert_eq!(
        h.ask(&QueryBuilder::new("fast.test", 1).id(2).build())
            .await
            .metadata
            .id,
        2
    );
    h.state.release.notify_one();
    assert_eq!(h.recv().await.metadata.id, 1);
}

#[tokio::test(flavor = "local")]
async fn short_oversize_and_responses_never_reach_the_handler() {
    let h = Harness::v4().await;
    h.client.send(&[0; 11]).await.unwrap();
    let mut oversize = query_bytes("big.test", 1);
    oversize.resize(4_097, 0);
    h.client.send(&oversize).await.unwrap();
    let mut response = query_bytes("resp.test", 1);
    response[2] |= 0x80; // QR=1
    h.client.send(&response).await.unwrap();
    h.assert_silent().await;
    assert_eq!(h.state.calls.get(), 1, "only the probe reached the handler");
    let stats = h.server.stats();
    assert_eq!((stats.short_or_oversize, stats.response_dropped), (2, 1));
}

#[tokio::test(flavor = "local")]
async fn query_of_exactly_the_cap_is_answered() {
    let h = Harness::v4().await;
    // A valid query padded to 4,096 bytes with an EDNS padding option (RFC 7830, code 12).
    let mut packet = QueryBuilder::new("cap.test", 1).id(9).build();
    packet[11] = 1; // ARCOUNT
    let rdlen = 4_096 - packet.len() - 11;
    packet.extend_from_slice(&[0, 0, 41, 4, 0xd0, 0, 0, 0, 0]);
    packet.extend_from_slice(&u16::try_from(rdlen).unwrap().to_be_bytes());
    packet.extend_from_slice(&[0, 12]);
    packet.extend_from_slice(&u16::try_from(rdlen - 4).unwrap().to_be_bytes());
    packet.resize(4_096, 0);
    let reply = h.ask(&packet).await;
    assert_eq!(reply.metadata.id, 9);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(
        h.state.calls.get(),
        1,
        "the handler answered, not a FORMERR"
    );
}

#[tokio::test(flavor = "local")]
async fn malformed_query_gets_formerr_without_the_handler() {
    let h = Harness::v4().await;
    // Header: ID 0x4242, RD, QDCOUNT=1; then a label that ends early.
    let packet = [0x42, 0x42, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'a'];
    let reply = h.ask(&packet).await;
    assert_eq!(reply.metadata.id, 0x4242);
    assert_eq!(reply.metadata.response_code, ResponseCode::FormErr);
    assert!(reply.queries.is_empty());
    assert_eq!((h.state.calls.get(), h.server.stats().formerr), (0, 1));
}

#[tokio::test(flavor = "local")]
async fn drop_outcome_and_short_handler_reply_send_nothing() {
    let h = Harness::v4().await;
    h.client.send(&query_bytes("drop.test", 1)).await.unwrap();
    h.client.send(&query_bytes("short.test", 1)).await.unwrap();
    h.assert_silent().await;
    assert_eq!(h.state.calls.get(), 3);
    assert_eq!(h.server.stats().bad_handler_reply, 1);
}

#[tokio::test(flavor = "local")]
async fn in_flight_cap_drops_and_frees_its_slot() {
    let options = ServerOptions {
        udp_in_flight: 1,
        ..ServerOptions::default()
    };
    let h = Harness::start("127.0.0.1:0".parse().unwrap(), options).await;
    h.client
        .send(&QueryBuilder::new("slow.test", 1).id(1).build())
        .await
        .unwrap();
    h.state.started.notified().await;
    h.client
        .send(&QueryBuilder::new("fast.test", 1).id(2).build())
        .await
        .unwrap();
    h.wait_received(2).await;
    h.state.release.notify_one();
    assert_eq!(
        h.recv().await.metadata.id,
        1,
        "the capped query got no reply"
    );
    assert_eq!(h.server.stats().udp_overload, 1);
    // The finished task released its slot.
    assert_eq!(
        h.ask(&QueryBuilder::new("fast.test", 1).id(3).build())
            .await
            .metadata
            .id,
        3
    );
    assert_eq!(h.state.calls.get(), 2);
}

#[tokio::test(flavor = "local")]
async fn large_reply_to_a_non_edns_client_is_truncated() {
    let h = Harness::v4().await;
    let reply = h
        .ask(&QueryBuilder::new("big600.test", 16).id(5).build())
        .await;
    assert_eq!(reply.metadata.id, 5);
    assert!(reply.metadata.truncation);
    assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
    assert_eq!(reply.queries[0].name().to_ascii(), "big600.test.");
    assert!(reply.answers.is_empty() && reply.edns.is_none());
    assert_eq!(h.server.stats().truncated, 1);
    // 512 bytes still fit.
    let reply = h.ask(&QueryBuilder::new("big512.test", 16).build()).await;
    assert!(!reply.metadata.truncation && reply.answers.len() == 1);
}

#[tokio::test(flavor = "local")]
async fn edns_client_gets_up_to_its_size() {
    let h = Harness::v4().await;
    let reply = h.ask(&edns_query("big600.test", 6, 1232, 0)).await;
    assert!(!reply.metadata.truncation);
    assert_eq!(reply.answers.len(), 1);
    // Over 1232 is truncated, and the TC reply echoes an OPT.
    let reply = h.ask(&edns_query("big1233.test", 7, 1232, 0)).await;
    assert!(reply.metadata.truncation && reply.answers.is_empty());
    let edns: &Edns = reply.edns.as_ref().unwrap();
    assert_eq!(edns.max_payload(), 1232);
}

#[tokio::test(flavor = "local")]
async fn client_size_is_clamped_to_512_and_max_udp_payload() {
    let h = Harness::v4().await;
    // 4000 is lowered to the default max_udp_payload, 1232.
    let reply = h.ask(&edns_query("big1300.test", 1, 4000, 0)).await;
    assert!(reply.metadata.truncation);
    // 100 is raised to 512.
    let reply = h.ask(&edns_query("big500.test", 2, 100, 0)).await;
    assert!(!reply.metadata.truncation);
    // A higher max_udp_payload lets 4000 through.
    let options = ServerOptions {
        max_udp_payload: 4_096,
        ..ServerOptions::default()
    };
    let h = Harness::start("127.0.0.1:0".parse().unwrap(), options).await;
    let reply = h.ask(&edns_query("big1300.test", 3, 4000, 0)).await;
    assert!(!reply.metadata.truncation);
}

#[tokio::test(flavor = "local")]
async fn unknown_edns_version_gets_badvers() {
    let h = Harness::v4().await;
    let reply = h.ask(&edns_query("example.test", 0x99, 1232, 1)).await;
    assert_eq!(reply.metadata.id, 0x99);
    // BADVERS (16) shares its value with BADSIG, which is what hickory calls it.
    assert_eq!(u16::from(reply.metadata.response_code), 16);
    assert_eq!(reply.edns.as_ref().unwrap().version(), 0);
    assert_eq!(h.state.calls.get(), 0);
    assert_eq!(h.server.stats().badvers, 1);
}
