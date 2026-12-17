//! Forwarder against `FakeUpstream` on loopback (SPEC-upstream §5, §10 M1.12).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

use std::cell::Cell;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_testkit::{FakeUpstream, QueryBuilder, Script};
use fenrir_upstream::{
    Forwarder, ForwarderOptions, Resolve, ResolveError, RouteId, Transport, UdpTransport,
    UpstreamError,
};
use hickory_proto::op::{Message, OpCode, ResponseCode};
use tokio::time::Instant;

/// A UDP transport that counts its exchanges.
struct Counting {
    inner: UdpTransport,
    calls: Rc<Cell<u32>>,
}

impl Transport for Counting {
    async fn exchange(
        &self,
        query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.exchange(query, key, deadline, resp).await
    }
}

fn counting(addr: SocketAddr) -> (Counting, Rc<Cell<u32>>) {
    let calls = Rc::new(Cell::new(0));
    let t = Counting {
        inner: UdpTransport::new(addr),
        calls: Rc::clone(&calls),
    };
    (t, calls)
}

fn key(name: &str, cd: bool) -> QueryKey {
    let q = QueryBuilder::new(name, 1).cd(cd).build();
    QueryView::parse(&q).unwrap().key()
}

/// A key with the DO bit set (the client sent an OPT with DO=1).
fn key_do(name: &str) -> QueryKey {
    let q = QueryBuilder::new(name, 1).edns(1232, true).build();
    QueryView::parse(&q).unwrap().key()
}

fn forwarder(addrs: &[SocketAddr]) -> Forwarder<UdpTransport> {
    let upstreams = addrs.iter().map(|&a| UdpTransport::new(a)).collect();
    Forwarder::new(upstreams, ForwarderOptions::default())
}

/// A UDP port nothing listens on.
fn closed_port() -> SocketAddr {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

#[tokio::test(flavor = "local")]
async fn upstream_query_is_built_from_the_key() {
    let fake = FakeUpstream::start().await;
    let f = forwarder(&[fake.addr()]);
    let keys = [
        (key("WwW.Example.COM", false), false, false),
        (key("WwW.Example.COM", true), true, false),
        (key_do("WwW.Example.COM"), false, true),
    ];
    for (key, cd, dnssec_ok) in keys {
        let mut out = vec![0xff];
        let meta = f.resolve(&key, RouteId::DEFAULT, &mut out).await.unwrap();
        assert_eq!(meta.upstream, 0);
        let sent = Message::from_vec(&fake.received().last().unwrap().bytes).unwrap();
        assert_eq!(sent.queries[0].name().to_ascii(), "www.example.com.");
        assert_eq!(sent.metadata.op_code, OpCode::Query);
        assert!(sent.metadata.recursion_desired);
        assert_eq!(sent.metadata.checking_disabled, cd);
        // Always one OPT with our payload size and the key's DO (SPEC-upstream §4).
        let edns = sent.edns.as_ref().unwrap();
        assert_eq!(
            (edns.max_payload(), edns.flags().dnssec_ok),
            (1232, dnssec_ok)
        );
        assert!(sent.additionals.is_empty());
        let reply = Message::from_vec(&out).unwrap();
        assert_eq!(reply.metadata.id, sent.metadata.id);
        assert_eq!(reply.answers.len(), 1);
    }
}

#[tokio::test(flavor = "local", start_paused = true)]
async fn silence_times_out_at_the_total_deadline_after_4_attempts() {
    let fake = FakeUpstream::start().await;
    fake.script("silent.test", Script::Silent);
    let (t, calls) = counting(fake.addr());
    let f = Forwarder::new(vec![t], ForwarderOptions::default());
    let start = Instant::now();
    let mut out = Vec::new();
    let result = f
        .resolve(&key("silent.test", false), RouteId::DEFAULT, &mut out)
        .await;
    assert_eq!(result, Err(ResolveError::Timeout));
    assert_eq!(Instant::now() - start, Duration::from_secs(4));
    assert_eq!(calls.get(), 4);
    assert!(out.is_empty());
    fake.wait_for_queries(4).await;
    let ids: HashSet<_> = fake
        .received()
        .iter()
        .map(|r| [r.bytes[0], r.bytes[1]])
        .collect();
    assert!(ids.len() >= 2, "each attempt has a fresh ID: {ids:?}");
}

#[tokio::test(flavor = "local")]
async fn closed_port_fails_after_exactly_one_attempt() {
    let (t, calls) = counting(closed_port());
    let f = Forwarder::new(vec![t], ForwarderOptions::default());
    let result = f
        .resolve(
            &key("example.com", false),
            RouteId::DEFAULT,
            &mut Vec::new(),
        )
        .await;
    assert_eq!(result, Err(ResolveError::AllFailed));
    assert_eq!(calls.get(), 1);
}

#[tokio::test(flavor = "local")]
async fn refused_notimp_formerr_count_as_failures() {
    let fake = FakeUpstream::start().await;
    let f = forwarder(&[fake.addr()]);
    for (i, rcode) in [5_u8, 4, 1].into_iter().enumerate() {
        let name = format!("rcode{rcode}.test");
        fake.script(&name, Script::Rcode(rcode));
        let mut out = Vec::new();
        let result = f
            .resolve(&key(&name, false), RouteId::DEFAULT, &mut out)
            .await;
        assert_eq!(result, Err(ResolveError::AllFailed), "rcode {rcode}");
        assert!(out.is_empty());
        assert_eq!(fake.received().len(), i + 1, "not retried");
    }
}

#[tokio::test(flavor = "local")]
async fn servfail_and_nxdomain_are_answers() {
    let fake = FakeUpstream::start().await;
    let f = forwarder(&[fake.addr()]);
    for (rcode, expected) in [(2, ResponseCode::ServFail), (3, ResponseCode::NXDomain)] {
        let name = format!("rcode{rcode}.test");
        fake.script(&name, Script::Rcode(rcode));
        let mut out = Vec::new();
        f.resolve(&key(&name, false), RouteId::DEFAULT, &mut out)
            .await
            .unwrap();
        assert_eq!(
            Message::from_vec(&out).unwrap().metadata.response_code,
            expected
        );
    }
}

#[tokio::test(flavor = "local")]
async fn failing_upstream_moves_on_to_the_next() {
    let refusing = FakeUpstream::start().await;
    refusing.script("example.com", Script::Rcode(5));
    let good = FakeUpstream::start().await;
    let f = forwarder(&[closed_port(), refusing.addr(), good.addr()]);
    let mut out = Vec::new();
    let meta = f
        .resolve(&key("example.com", false), RouteId::DEFAULT, &mut out)
        .await
        .unwrap();
    assert_eq!(meta.upstream, 2);
    assert_eq!(Message::from_vec(&out).unwrap().answers.len(), 1);
}

#[tokio::test(flavor = "local")]
async fn max_outstanding_reached_is_overloaded() {
    let fake = FakeUpstream::start().await;
    fake.script("slow.test", Script::Delay(Duration::from_millis(200)));
    let options = ForwarderOptions {
        max_outstanding: 1,
        ..ForwarderOptions::default()
    };
    let f = Rc::new(Forwarder::new(
        vec![UdpTransport::new(fake.addr())],
        options,
    ));
    let first = tokio::task::spawn_local({
        let f = Rc::clone(&f);
        async move {
            let mut out = Vec::new();
            f.resolve(&key("slow.test", false), RouteId::DEFAULT, &mut out)
                .await
        }
    });
    fake.wait_for_queries(1).await;
    let second = f
        .resolve(
            &key("example.com", false),
            RouteId::DEFAULT,
            &mut Vec::new(),
        )
        .await;
    assert_eq!(second, Err(ResolveError::Overloaded));
    assert_eq!(fake.received().len(), 1, "nothing was sent");
    assert!(first.await.unwrap().is_ok());
    // The slot is free again.
    let third = f
        .resolve(
            &key("example.com", false),
            RouteId::DEFAULT,
            &mut Vec::new(),
        )
        .await;
    assert!(third.is_ok());
}
