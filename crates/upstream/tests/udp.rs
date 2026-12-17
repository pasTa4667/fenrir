//! UDP transport against `FakeUpstream` on loopback (SPEC-upstream §3, §10 M1.11).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::Duration;

use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_testkit::{FakeUpstream, QueryBuilder, Script};
use fenrir_upstream::{Transport, UdpTransport, UpstreamError};
use hickory_proto::op::Message;
use hickory_proto::rr::RData;
use hickory_proto::rr::rdata::A;
use tokio::time::Instant;

fn query(name: &str) -> (Vec<u8>, QueryKey) {
    let q = QueryBuilder::new(name, 1).id(0).build();
    let key = QueryView::parse(&q).unwrap().key();
    (q, key)
}

/// One exchange for `name` with a 5 s deadline. Returns the result, the response and the
/// query as sent (with the transport's ID).
async fn exchange(t: &UdpTransport, name: &str) -> (Result<(), UpstreamError>, Vec<u8>, Vec<u8>) {
    let (mut q, key) = query(name);
    let mut resp = vec![0xff; 3]; // stale content must be cleared
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = t.exchange(&mut q, &key, deadline, &mut resp).await;
    (result, resp, q)
}

/// Asserts `resp` is the fake's correct answer to the query it received last.
fn assert_answer(fake: &FakeUpstream, resp: &[u8], sent: &[u8]) {
    let received = fake.received().last().unwrap().bytes.clone();
    assert_eq!(received, sent, "the fake got exactly the bytes we sent");
    let m = Message::from_vec(resp).unwrap();
    assert_eq!(m.metadata.id.to_be_bytes(), [sent[0], sent[1]]);
    assert_eq!(m.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
}

#[tokio::test(flavor = "local")]
async fn answer_is_returned() {
    let fake = FakeUpstream::start().await;
    let t = UdpTransport::new(fake.addr());
    let (result, resp, sent) = exchange(&t, "example.com").await;
    assert_eq!(result, Ok(()));
    assert_answer(&fake, &resp, &sent);
    assert_eq!(t.mismatched(), 0);
}

#[tokio::test(flavor = "local")]
async fn bad_replies_are_ignored_until_the_correct_one() {
    let fake = FakeUpstream::start().await;
    let t = UdpTransport::new(fake.addr());
    let cases = [
        ("wrong-id.test", Script::WrongId, 1),
        ("wrong-question.test", Script::WrongQuestion, 1),
        ("oversize.test", Script::Oversize, 1),
        // The connected socket's kernel filter drops it before we see it.
        ("other-port.test", Script::OtherPort, 0),
    ];
    let mut mismatched = 0;
    for (name, script, ignored) in cases {
        fake.script(name, script);
        let (result, resp, sent) = exchange(&t, name).await;
        assert_eq!(result, Ok(()), "{name}");
        assert_answer(&fake, &resp, &sent);
        mismatched += ignored;
        assert_eq!(t.mismatched(), mismatched, "{name}");
    }
}

#[tokio::test(flavor = "local", start_paused = true)]
async fn silence_times_out_at_the_deadline() {
    let fake = FakeUpstream::start().await;
    fake.script("silent.test", Script::Silent);
    let t = UdpTransport::new(fake.addr());
    let (mut q, key) = query("silent.test");
    let mut resp = Vec::new();
    let start = Instant::now();
    let deadline = start + Duration::from_secs(2);
    let result = t.exchange(&mut q, &key, deadline, &mut resp).await;
    assert_eq!(result, Err(UpstreamError::Timeout));
    assert_eq!(Instant::now(), deadline);
    assert!(resp.is_empty());
    fake.wait_for_queries(1).await;
}

#[tokio::test(flavor = "local")]
async fn closed_port_is_connection_refused() {
    // A port that was just free: nothing listens there, so the host answers ICMP unreachable.
    let addr: SocketAddr = {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap()
    };
    let t = UdpTransport::new(addr);
    let (result, resp, _) = exchange(&t, "example.com").await;
    assert_eq!(
        result,
        Err(UpstreamError::Io(std::io::ErrorKind::ConnectionRefused))
    );
    assert!(resp.is_empty());
}

#[tokio::test(flavor = "local")]
async fn every_exchange_uses_a_fresh_id_and_source_port() {
    let fake = FakeUpstream::start().await;
    let t = UdpTransport::new(fake.addr());
    for _ in 0..8 {
        assert_eq!(exchange(&t, "example.com").await.0, Ok(()));
    }
    let received = fake.received();
    let ids: HashSet<_> = received.iter().map(|r| [r.bytes[0], r.bytes[1]]).collect();
    let ports: HashSet<_> = received.iter().map(|r| r.from.port()).collect();
    // 8 random 16-bit IDs (or ports) all equal by chance: ≈ 2^-112.
    assert!(ids.len() >= 2, "IDs: {ids:?}");
    assert!(ports.len() >= 2, "ports: {ports:?}");
}

#[tokio::test(flavor = "local")]
async fn query_shorter_than_a_header_is_rejected() {
    let fake = FakeUpstream::start().await;
    let t = UdpTransport::new(fake.addr());
    let (_, key) = query("example.com");
    let mut resp = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let result = t.exchange(&mut [0; 11], &key, deadline, &mut resp).await;
    assert_eq!(
        result,
        Err(UpstreamError::Io(std::io::ErrorKind::InvalidInput))
    );
    assert!(fake.received().is_empty());
}
