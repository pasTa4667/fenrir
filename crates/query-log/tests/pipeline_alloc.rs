//! The real collector sink stays allocation-free inside blocked/local/cache-hit handlers.
use arc_swap::ArcSwap;
use fenrir_cache::{Cache, CacheOptions};
use fenrir_dns_server::{Handler, Outcome, Protocol, Request};
use fenrir_dns_wire::{LocalData, LocalRecord, NameBuf, QueryKey, QueryView, write_local};
use fenrir_pipeline::Pipeline;
use fenrir_policy::PolicyBuilder;
use fenrir_query_log::{Limits, Log, Sink};
use fenrir_testkit::{CountingAllocator, QueryBuilder, allocations_during};
use fenrir_upstream::{Resolve, ResolveError, ResolveMeta, RouteId};
use std::{
    pin::pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;
struct Reply(Vec<u8>);
impl Resolve for Reply {
    async fn resolve(
        &self,
        _: &QueryKey,
        _: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        out.clear();
        out.extend_from_slice(&self.0);
        Ok(ResolveMeta {
            upstream: 0,
            rtt: Duration::ZERO,
        })
    }
}
fn poll(p: &Pipeline<Reply, Sink>, req: &Request<'_>, out: &mut Vec<u8>) -> Option<Outcome> {
    let mut future = pin!(p.handle(req, out));
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(outcome) => Some(outcome),
        Poll::Pending => None,
    }
}
#[test]
fn real_sink_block_local_cache_and_full_queue_are_allocation_free() {
    let mut b = PolicyBuilder::new();
    b.deny_exact("blocked.test").unwrap();
    b.local("local.test", 1, "192.0.2.1", 60).unwrap();
    let q = QueryBuilder::new("cached.test", 1).build();
    let mut reply = Vec::new();
    write_local(
        &QueryView::parse(&q).unwrap(),
        &[LocalRecord {
            name: NameBuf::from_text("cached.test").unwrap(),
            data: LocalData::Address("192.0.2.1".parse().unwrap()),
            ttl: 60,
        }],
        1232,
        &mut reply,
    );
    let (sink, mut log) = Log::new(Limits {
        queue: 2,
        ring: 4,
        pending: 4,
        ..Limits::default()
    })
    .unwrap();
    let p = Pipeline::new(
        Reply(reply),
        Arc::new(ArcSwap::from_pointee(b.build().unwrap())),
        sink.clone(),
        1232,
    )
    .with_cache(Cache::new(CacheOptions::default()));
    let mut out = Vec::with_capacity(4096);
    for name in ["blocked.test", "local.test", "cached.test"] {
        let packet = QueryBuilder::new(name, 1).edns(1232, false).build();
        let req = Request {
            query: QueryView::parse(&packet).unwrap(),
            client: "127.0.0.1:1234".parse().unwrap(),
            local: "127.0.0.1".parse().unwrap(),
            protocol: Protocol::Udp,
        };
        assert_eq!(poll(&p, &req, &mut out), Some(Outcome::Reply));
        log.drain();
        log.take_pending();
        for _ in 0..10 {
            let (results, n) = allocations_during(|| {
                [
                    poll(&p, &req, &mut out),
                    poll(&p, &req, &mut out),
                    poll(&p, &req, &mut out),
                ]
            });
            assert_eq!(results, [Some(Outcome::Reply); 3]);
            assert_eq!(n, 0);
            log.drain();
            log.take_pending();
        }
    }
    assert!(sink.dropped() > 0);
}
