//! The whole handler for the two local answers (SPEC §9, M3.8): a cache hit (lookup, copy,
//! TTL aging, ID/case/OPT fix-up) and a blocked query (policy + synthesis), as the server
//! calls it. The future is polled once by hand: neither path waits.
//!
//! Run with `cargo bench -p fenrir-pipeline`. Numbers go into `bench/results/`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "benchmark setup: a panic is a broken benchmark, never a crash on input"
)]

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use arc_swap::ArcSwap;
use criterion::{Criterion, criterion_group, criterion_main};
use fenrir_cache::{Cache, CacheOptions};
use fenrir_dns_server::{Handler, Outcome, Protocol, Request};
use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_pipeline::{NoopSink, Pipeline};
use fenrir_policy::PolicyBuilder;
use fenrir_testkit::QueryBuilder;
use fenrir_upstream::{Resolve, ResolveError, ResolveMeta, RouteId};
use hickory_proto::op::{Edns, Message, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};

/// Answers at once with one A record and an OPT.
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

fn bench(c: &mut Criterion) {
    let mut b = PolicyBuilder::new();
    b.deny_exact("ads.example").unwrap();
    let policy = Arc::new(ArcSwap::from_pointee(b.build().unwrap()));
    let p = Pipeline::new(Upstream, policy, NoopSink, 1232)
        .with_cache(Cache::new(CacheOptions::default()));
    let mut out = Vec::with_capacity(4096);
    let cases = [
        (
            "cache hit, no EDNS",
            QueryBuilder::new("www.example.com", 1).build(),
        ),
        (
            "cache hit, EDNS",
            QueryBuilder::new("WWW.Example.com", 1)
                .edns(1232, false)
                .build(),
        ),
        (
            "blocked, no EDNS",
            QueryBuilder::new("ads.example", 1).build(),
        ),
    ];
    for (name, q) in cases {
        handle(&p, &q, &mut out); // fills the cache
        c.bench_function(&format!("pipeline/{name}"), |b| {
            b.iter(|| black_box(handle(&p, black_box(&q), &mut out)))
        });
    }
    assert!(p.cache_stats().hits > 0);
}

criterion_group!(benches, bench);
criterion_main!(benches);
