//! Coalescing identical in-flight queries (SPEC-upstream §8, §10 M1.23; ADR-008).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_testkit::{FakeUpstream, QueryBuilder, Script};
use fenrir_upstream::{
    Coalescing, Forwarder, ForwarderOptions, Resolve, ResolveError, ResolveMeta, RouteId,
    UdpTransport,
};
use hickory_proto::op::Message;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

fn key(name: &str, cd: bool) -> QueryKey {
    QueryView::parse(&QueryBuilder::new(name, 1).cd(cd).build())
        .unwrap()
        .key()
}

type Spawned = JoinHandle<Result<(ResolveMeta, Vec<u8>), ResolveError>>;

/// Starts `resolve(key)` in its own task.
fn spawn<R: Resolve + 'static>(r: &Rc<R>, key: QueryKey) -> Spawned {
    let r = Rc::clone(r);
    tokio::task::spawn_local(async move {
        let mut out = Vec::new();
        let meta = r.resolve(&key, RouteId::DEFAULT, &mut out).await?;
        Ok((meta, out))
    })
}

/// A coalescing forwarder over a FakeUpstream that answers after 100 ms.
async fn slow_upstream() -> (FakeUpstream, Rc<Coalescing<Forwarder<UdpTransport>>>) {
    let fake = FakeUpstream::start().await;
    for name in ["example.com", "other.test"] {
        fake.script(name, Script::Delay(Duration::from_millis(100)));
    }
    let f = Forwarder::new(
        vec![UdpTransport::new(fake.addr())],
        ForwarderOptions::default(),
    );
    (fake, Rc::new(Coalescing::new(f)))
}

#[tokio::test(flavor = "local")]
async fn different_routes_never_coalesce() {
    let (fake, c) = slow_upstream().await;
    let a = spawn(&c, key("example.com", false));
    let other = c.clone();
    let b = tokio::task::spawn_local(async move {
        let mut bytes = Vec::new();
        other
            .resolve(&key("example.com", false), RouteId(7), &mut bytes)
            .await
    });
    a.await.unwrap().unwrap();
    b.await.unwrap().unwrap();
    assert_eq!(fake.received().len(), 2);
}
#[tokio::test(flavor = "local")]
async fn ten_identical_queries_send_one() {
    let (fake, c) = slow_upstream().await;
    let tasks: Vec<_> = (0..10)
        .map(|_| spawn(&c, key("example.com", false)))
        .collect();
    for task in tasks {
        let (_, out) = task.await.unwrap().unwrap();
        assert_eq!(Message::from_vec(&out).unwrap().answers.len(), 1);
    }
    assert_eq!(fake.received().len(), 1);
    assert_eq!(c.in_flight(), 0, "the entry is removed");
}

#[tokio::test(flavor = "local")]
async fn different_cd_is_a_different_query() {
    let (fake, c) = slow_upstream().await;
    let a = spawn(&c, key("example.com", false));
    let b = spawn(&c, key("example.com", true));
    a.await.unwrap().unwrap();
    b.await.unwrap().unwrap();
    assert_eq!(fake.received().len(), 2);
}

#[tokio::test(flavor = "local")]
async fn letter_case_is_the_same_query() {
    let (fake, c) = slow_upstream().await;
    let a = spawn(&c, key("Example.COM", false));
    let b = spawn(&c, key("example.com", false));
    a.await.unwrap().unwrap();
    b.await.unwrap().unwrap();
    assert_eq!(fake.received().len(), 1);
}

/// A resolver that waits for `release`, then returns `result`, counting calls.
struct Gated {
    release: Notify,
    calls: Cell<u32>,
    result: Result<(), ResolveError>,
}

impl Resolve for Gated {
    async fn resolve(
        &self,
        _key: &QueryKey,
        _route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        self.calls.set(self.calls.get() + 1);
        self.release.notified().await;
        self.result?;
        out.extend_from_slice(b"answer bytes");
        Ok(ResolveMeta {
            upstream: 0,
            rtt: Duration::ZERO,
        })
    }
}

fn gated(result: Result<(), ResolveError>) -> Rc<Gated> {
    Rc::new(Gated {
        release: Notify::new(),
        calls: Cell::new(0),
        result,
    })
}

/// Lets every spawned task run until it waits.
async fn settle() {
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

/// `Coalescing` over a shared `Gated`.
struct Shared(Rc<Gated>);

impl Resolve for Shared {
    async fn resolve(
        &self,
        key: &QueryKey,
        route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        self.0.resolve(key, route, out).await
    }
}

#[tokio::test(flavor = "local")]
async fn an_error_reaches_every_waiter() {
    let inner = gated(Err(ResolveError::AllFailed));
    let c = Rc::new(Coalescing::new(Shared(Rc::clone(&inner))));
    let tasks: Vec<_> = (0..5).map(|_| spawn(&c, key("a.test", false))).collect();
    settle().await;
    inner.release.notify_waiters();
    for task in tasks {
        assert_eq!(task.await.unwrap(), Err(ResolveError::AllFailed));
    }
    assert_eq!(inner.calls.get(), 1);
    assert_eq!(c.in_flight(), 0);
}

#[tokio::test(flavor = "local")]
async fn a_dropped_waiter_does_not_stop_the_others() {
    let inner = gated(Ok(()));
    let c = Rc::new(Coalescing::new(Shared(Rc::clone(&inner))));
    let first = spawn(&c, key("a.test", false));
    let second = spawn(&c, key("a.test", false));
    settle().await;
    first.abort(); // the caller that started the query goes away
    settle().await;
    inner.release.notify_waiters();
    let (_, out) = second.await.unwrap().unwrap();
    assert_eq!(out, b"answer bytes");
    assert_eq!(inner.calls.get(), 1);
    assert_eq!(c.in_flight(), 0);
}

#[tokio::test(flavor = "local")]
async fn limits_make_extra_queries_go_uncoalesced() {
    let inner = gated(Ok(()));
    let c = Rc::new(Coalescing::new(Shared(Rc::clone(&inner))).with_limits(2, 3));
    // Two keys fill the map; a third key resolves on its own.
    let mut tasks = vec![
        spawn(&c, key("a.test", false)),
        spawn(&c, key("b.test", false)),
        spawn(&c, key("c.test", false)),
    ];
    settle().await;
    assert_eq!((c.in_flight(), inner.calls.get()), (2, 3));
    // Three waiters fill a key; the fourth resolves on its own.
    for _ in 0..3 {
        tasks.push(spawn(&c, key("a.test", false)));
    }
    settle().await;
    assert_eq!(
        inner.calls.get(),
        4,
        "waiters 2 and 3 joined, the 4th did not"
    );
    inner.release.notify_waiters();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(c.in_flight(), 0);
}

#[tokio::test(flavor = "local")]
async fn default_limit_is_1024_keys() {
    let inner = gated(Ok(()));
    let c = Rc::new(Coalescing::new(Shared(Rc::clone(&inner))));
    let tasks: Vec<_> = (0..1025)
        .map(|i| spawn(&c, key(&format!("k{i}.test"), false)))
        .collect();
    for _ in 0..10_000 {
        if inner.calls.get() == 1025 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(c.in_flight(), 1024, "the 1,025th key went uncoalesced");
    assert_eq!(inner.calls.get(), 1025);
    inner.release.notify_waiters();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(c.in_flight(), 0);
}
