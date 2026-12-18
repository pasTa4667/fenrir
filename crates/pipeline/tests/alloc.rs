//! The hot path makes no heap allocation (SPEC §7.1.2, §12.1): a blocked answer and a cache
//! hit, for clients with and without EDNS, counted by `testkit::CountingAllocator`.
//!
//! The handler's future is polled once by hand on the test thread: with a cache hit or a
//! block there is nothing to wait for, and no runtime runs that could allocate on its own.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test-only crate: a panic is a failed test"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use arc_swap::ArcSwap;
use fenrir_cache::{Cache, CacheOptions};
use fenrir_dns_server::{Handler, Outcome, Protocol, Request};
use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_pipeline::{NoopSink, Pipeline};
use fenrir_policy::PolicyBuilder;
use fenrir_testkit::{CountingAllocator, QueryBuilder, allocations_during};
use fenrir_upstream::{Resolve, ResolveError, ResolveMeta, RouteId};
use hickory_proto::op::{Edns, Message, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Answers every question with one A record and an OPT, immediately.
struct Upstream;

impl Resolve for Upstream {
    async fn resolve(
        &self,
        key: &QueryKey,
        _route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        let name = Name::from_ascii(key.qname.as_str()).unwrap();
        let mut m = Message::response(1, OpCode::Query);
        m.add_query(Query::query(name.clone(), RecordType::A));
        m.add_answer(Record::from_rdata(
            name,
            300,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        m.set_edns(Edns::new());
        out.clear();
        out.extend_from_slice(&m.to_vec().unwrap());
        Ok(ResolveMeta {
            upstream: 0,
            rtt: Duration::ZERO,
        })
    }
}

fn pipeline() -> Pipeline<Upstream, NoopSink> {
    let mut b = PolicyBuilder::new();
    b.deny_exact("ads.test").unwrap();
    let policy = Arc::new(ArcSwap::from_pointee(b.build().unwrap()));
    Pipeline::new(Upstream, policy, NoopSink, 1232).with_cache(Cache::new(CacheOptions::default()))
}

/// Handles `packet` once, polling the future by hand. Panics if it would have to wait.
fn handle(p: &Pipeline<Upstream, NoopSink>, packet: &[u8], out: &mut Vec<u8>) -> Outcome {
    let req = Request {
        query: QueryView::parse(packet).unwrap(),
        client: (Ipv4Addr::new(192, 168, 1, 20), 5353).into(),
        local: IpAddr::V4(Ipv4Addr::LOCALHOST),
        protocol: Protocol::Udp,
    };
    let mut future = pin!(p.handle(&req, out));
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("the handler had to wait"),
    }
}

/// Allocations made by handling `packet`, after one warm-up run of the same query (first
/// uses of thread-locals and tracing callsites, and the cache insert on a miss).
fn steady_state_allocations(packet: &[u8]) -> u64 {
    let p = pipeline();
    let mut out = Vec::with_capacity(4096);
    assert_eq!(handle(&p, packet, &mut out), Outcome::Reply);
    let (outcome, n) = allocations_during(|| handle(&p, packet, &mut out));
    assert_eq!(outcome, Outcome::Reply);
    assert!(!out.is_empty());
    n
}

#[test]
fn a_blocked_answer_makes_no_allocation() {
    for q in [
        QueryBuilder::new("ads.test", 1).build(),
        QueryBuilder::new("Ads.Test", 28).edns(1232, true).build(),
    ] {
        assert_eq!(steady_state_allocations(&q), 0);
    }
}

#[test]
fn a_cache_hit_makes_no_allocation() {
    for q in [
        QueryBuilder::new("example.com", 1).build(),
        QueryBuilder::new("Example.COM", 1)
            .edns(1232, false)
            .build(),
    ] {
        assert_eq!(steady_state_allocations(&q), 0);
    }
    // The second run above really was a hit.
    let p = pipeline();
    let q = QueryBuilder::new("example.com", 1).build();
    let mut out = Vec::with_capacity(4096);
    handle(&p, &q, &mut out);
    handle(&p, &q, &mut out);
    assert_eq!(p.cache_stats().hits, 1);
}

#[test]
fn the_counter_sees_allocations() {
    // A miss resolves and stores a new entry: that does allocate.
    let p = pipeline();
    let mut out = Vec::with_capacity(4096);
    handle(&p, &QueryBuilder::new("warm.test", 1).build(), &mut out);
    let q = QueryBuilder::new("other.test", 1).build();
    let (_, n) = allocations_during(|| handle(&p, &q, &mut out));
    assert!(n > 0);
}
