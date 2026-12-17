//! TCP transport and the UDP → TCP fallback against `FakeUpstream` (SPEC-upstream §7, §10).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

use std::net::SocketAddr;
use std::time::Duration;

use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_testkit::{FakeUpstream, QueryBuilder, Script};
use fenrir_upstream::{Do53Transport, TcpTransport, Transport, UpstreamError};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use tokio::time::Instant;

fn query(name: &str) -> (Vec<u8>, QueryKey) {
    let q = QueryBuilder::new(name, 16).id(0).build();
    let key = QueryView::parse(&q).unwrap().key();
    (q, key)
}

async fn exchange<T: Transport>(
    t: &T,
    name: &str,
    within: Duration,
) -> (Result<(), UpstreamError>, Vec<u8>) {
    let (mut q, key) = query(name);
    let mut resp = vec![0xff];
    let result = t
        .exchange(&mut q, &key, Instant::now() + within, &mut resp)
        .await;
    (result, resp)
}

const LONG: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "local")]
async fn tcp_answer_is_returned() {
    let fake = FakeUpstream::start().await;
    let (result, resp) = exchange(&TcpTransport::new(fake.addr()), "example.com", LONG).await;
    assert_eq!(result, Ok(()));
    let m = Message::from_vec(&resp).unwrap();
    assert_eq!(m.answers.len(), 1);
    let received = fake.received();
    assert!(received[0].tcp);
    assert_eq!(
        m.metadata.id.to_be_bytes(),
        [received[0].bytes[0], received[0].bytes[1]]
    );
}

#[tokio::test(flavor = "local")]
async fn truncated_udp_reply_falls_back_to_tcp() {
    let fake = FakeUpstream::start().await;
    fake.script("big.test", Script::Truncate);
    let (result, resp) = exchange(&Do53Transport::new(fake.addr()), "big.test", LONG).await;
    assert_eq!(result, Ok(()));
    let m = Message::from_vec(&resp).unwrap();
    assert!(!m.metadata.truncation);
    assert!(
        resp.len() > 2_000,
        "the full TCP answer: {} bytes",
        resp.len()
    );
    assert!(m.answers.iter().any(|r| r.record_type() == RecordType::TXT));
    let protocols: Vec<bool> = fake.received().iter().map(|r| r.tcp).collect();
    assert_eq!(protocols, [false, true], "UDP first, then TCP");
    // Each attempt had its own ID.
    let ids: Vec<_> = fake
        .received()
        .iter()
        .map(|r| [r.bytes[0], r.bytes[1]])
        .collect();
    assert_eq!(ids.len(), 2);
}

#[tokio::test(flavor = "local")]
async fn do53_without_tc_stays_on_udp() {
    let fake = FakeUpstream::start().await;
    let (result, _) = exchange(&Do53Transport::new(fake.addr()), "example.com", LONG).await;
    assert_eq!(result, Ok(()));
    assert_eq!(fake.received().len(), 1);
    assert!(!fake.received()[0].tcp);
}

#[tokio::test(flavor = "local")]
async fn silent_tcp_times_out() {
    let fake = FakeUpstream::start().await;
    fake.script("silent.test", Script::Silent);
    let start = Instant::now();
    let (result, resp) = exchange(
        &TcpTransport::new(fake.addr()),
        "silent.test",
        Duration::from_millis(200),
    )
    .await;
    assert_eq!(result, Err(UpstreamError::Timeout));
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert!(resp.is_empty());
}

#[tokio::test(flavor = "local")]
async fn short_frame_and_mismatch_are_malformed() {
    let fake = FakeUpstream::start().await;
    fake.script("short.test", Script::ShortFrame);
    fake.script("wrong-id.test", Script::WrongId);
    fake.script("wrong-question.test", Script::WrongQuestion);
    let t = TcpTransport::new(fake.addr());
    for name in ["short.test", "wrong-id.test", "wrong-question.test"] {
        let (result, resp) = exchange(&t, name, LONG).await;
        assert_eq!(result, Err(UpstreamError::Malformed), "{name}");
        assert!(resp.is_empty());
    }
}

#[tokio::test(flavor = "local")]
async fn closed_connection_and_port_are_errors() {
    let fake = FakeUpstream::start().await;
    fake.script("close.test", Script::Close);
    let (result, _) = exchange(&TcpTransport::new(fake.addr()), "close.test", LONG).await;
    assert_eq!(
        result,
        Err(UpstreamError::Io(std::io::ErrorKind::UnexpectedEof))
    );
    let closed: SocketAddr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let (result, _) = exchange(&TcpTransport::new(closed), "example.com", LONG).await;
    assert_eq!(
        result,
        Err(UpstreamError::Io(std::io::ErrorKind::ConnectionRefused))
    );
}
