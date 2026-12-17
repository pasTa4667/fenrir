//! `Pipeline` as the server's handler (SPEC-pipeline §3–§5): the M1 behavior table (moved
//! from the daemon's `ForwardHandler`), the blocked path, snapshots and events.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test"
)]

use std::cell::{Cell, RefCell};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use fenrir_dns_server::{Handler, Outcome, Protocol, Request};
use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_pipeline::{Pipeline, QueryEvent, QueryEventSink, Status};
use fenrir_policy::{
    BlockReason, BlockingMode, ForwardReason, PolicyBuilder, PolicySnapshot, ReplySettings,
    SpecialDomain,
};
use fenrir_testkit::QueryBuilder;
use fenrir_upstream::{Resolve, ResolveError, ResolveMeta, RouteId};
use hickory_proto::op::{Edns, Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};

/// A resolver that returns a fixed result and counts calls.
struct Fake {
    reply: Result<Vec<u8>, ResolveError>,
    calls: Cell<u32>,
}

impl Resolve for Fake {
    async fn resolve(
        &self,
        _key: &QueryKey,
        _route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        self.calls.set(self.calls.get() + 1);
        out.clear();
        out.extend_from_slice(self.reply.as_ref().map_err(|e| *e)?);
        Ok(ResolveMeta {
            upstream: 2,
            rtt: Duration::from_millis(1),
        })
    }
}

fn fake(reply: Result<Vec<u8>, ResolveError>) -> Fake {
    Fake {
        reply,
        calls: Cell::new(0),
    }
}

/// An upstream-style reply: ID 0x9999, lowercase question `name`, one A record, and an OPT
/// (payload 4096, DO=1), as upstreams send since we always ask with EDNS.
fn upstream_reply(name: &str) -> Vec<u8> {
    let name = Name::from_ascii(name).unwrap();
    let mut m = Message::response(0x9999, OpCode::Query);
    m.add_query(Query::query(name.clone(), RecordType::A));
    m.add_answer(Record::from_rdata(
        name,
        300,
        RData::A(A::new(192, 0, 2, 1)),
    ));
    let mut edns = Edns::new();
    edns.set_max_payload(4096).set_dnssec_ok(true);
    m.set_edns(edns);
    m.to_vec().unwrap()
}

/// One recorded event: status, rcode, upstream, name.
type Recorded = (Status, u8, Option<u8>, String);

/// Records every event's status, rcode, upstream and name.
#[derive(Clone, Default)]
struct Recorder(Rc<RefCell<Vec<Recorded>>>);

impl QueryEventSink for Recorder {
    fn record(&self, e: &QueryEvent<'_>) {
        let entry = (e.status, e.rcode, e.upstream, e.qname.as_str().to_owned());
        self.0.borrow_mut().push(entry);
    }
}

struct Harness {
    pipeline: Pipeline<Fake, Recorder>,
    policy: Arc<ArcSwap<PolicySnapshot>>,
    events: Recorder,
}

impl Harness {
    fn new(fake: Fake, policy: PolicySnapshot) -> Self {
        let policy = Arc::new(ArcSwap::from_pointee(policy));
        let events = Recorder::default();
        let pipeline = Pipeline::new(fake, Arc::clone(&policy), events.clone(), 1232);
        Self {
            pipeline,
            policy,
            events,
        }
    }

    /// Forwards everything not on `deny` (exact).
    fn denying(fake: Fake, deny: &[&str]) -> Self {
        let mut b = PolicyBuilder::new();
        for name in deny {
            b.deny_exact(name).unwrap();
        }
        Self::new(fake, b.build().unwrap())
    }

    async fn handle_from(&self, packet: &[u8], local: IpAddr) -> (Outcome, Message) {
        let req = Request {
            query: QueryView::parse(packet).unwrap(),
            client: "192.168.1.20:5353".parse().unwrap(),
            local,
            protocol: Protocol::Udp,
        };
        let mut out = Vec::new();
        let outcome = self.pipeline.handle(&req, &mut out).await;
        (outcome, Message::from_vec(&out).unwrap())
    }

    async fn handle(&self, packet: &[u8]) -> (Outcome, Message) {
        self.handle_from(packet, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
    }

    fn calls(&self) -> u32 {
        self.pipeline.resolver().calls.get()
    }

    fn statuses(&self) -> Vec<Status> {
        self.events.0.borrow().iter().map(|e| e.0).collect()
    }
}

// ---- The M1 behavior table (SPEC-pipeline §3 rows 1, 2, 4–6) ----

#[tokio::test(flavor = "local")]
async fn forwards_with_client_id_and_case() {
    let h = Harness::denying(fake(Ok(upstream_reply("example.com."))), &[]);
    let q = QueryBuilder::new("ExAmple.COM", 1).id(0x1a2b).build();
    let (outcome, m) = h.handle(&q).await;
    assert_eq!(outcome, Outcome::Reply);
    assert_eq!(m.metadata.id, 0x1a2b);
    assert_eq!(m.queries[0].name().to_ascii(), "ExAmple.COM.");
    assert_eq!(m.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    assert_eq!(h.calls(), 1);
    // The client sent no OPT, so it gets none (RFC 6891 §7).
    assert!(m.edns.is_none() && m.additionals.is_empty());
    let events = h.events.0.borrow();
    assert_eq!(
        events[0],
        (
            Status::Forwarded(ForwardReason::NotListed),
            0,
            Some(2),
            "example.com".into()
        )
    );
}

#[tokio::test(flavor = "local")]
async fn edns_client_gets_our_payload_size() {
    let h = Harness::denying(fake(Ok(upstream_reply("example.com."))), &[]);
    let q = QueryBuilder::new("example.com", 1).edns(4096, true).build();
    let (_, m) = h.handle(&q).await;
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    let edns = m.edns.unwrap();
    assert_eq!((edns.max_payload(), edns.flags().dnssec_ok), (1232, true));
    assert_eq!(m.answers.len(), 1);
}

#[tokio::test(flavor = "local")]
async fn servfail_when_the_reply_is_malformed_or_for_another_question() {
    let mut trailing = upstream_reply("example.com.");
    trailing.push(0); // strip_opt refuses the message
    for (reply, q) in [
        (
            trailing.clone(),
            QueryBuilder::new("example.com", 1).build(),
        ),
        (
            trailing,
            QueryBuilder::new("example.com", 1)
                .edns(1232, false)
                .build(),
        ),
        (
            upstream_reply("example.org."),
            QueryBuilder::new("example.com", 1).build(),
        ),
    ] {
        let h = Harness::denying(fake(Ok(reply)), &[]);
        let (_, m) = h.handle(&q).await;
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(m.queries[0].name().to_ascii(), "example.com.");
        assert_eq!(h.statuses(), [Status::ServFail]);
    }
}

#[tokio::test(flavor = "local")]
async fn refuses_signed_queries_and_zone_transfers() {
    let mut signed = QueryBuilder::new("example.com", 1).build();
    signed[11] = 1; // ARCOUNT: a TSIG record follows
    signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 1, 0]);
    let axfr = QueryBuilder::new("example.com", 252).build();
    let ixfr = QueryBuilder::new("example.com", 251).build();
    for q in [signed, axfr, ixfr] {
        let h = Harness::denying(fake(Ok(upstream_reply("example.com."))), &["example.com"]);
        let (_, m) = h.handle(&q).await;
        assert_eq!(m.metadata.response_code, ResponseCode::Refused);
        assert_eq!((h.calls(), h.statuses()), (0, vec![Status::Refused]));
    }
}

#[tokio::test(flavor = "local")]
async fn notimp_for_other_opcodes() {
    let h = Harness::denying(fake(Ok(upstream_reply("example.com."))), &[]);
    let mut q = QueryBuilder::new("example.com", 6).id(7).build();
    q[2] = (4 << 3) | (q[2] & 0x87); // opcode NOTIFY
    let (outcome, m) = h.handle(&q).await;
    assert_eq!(outcome, Outcome::Reply);
    assert_eq!(m.metadata.response_code, ResponseCode::NotImp);
    assert_eq!((m.metadata.id, h.calls()), (7, 0));
    assert_eq!(h.statuses(), [Status::NotImplemented]);
}

#[tokio::test(flavor = "local")]
async fn servfail_on_resolve_errors() {
    for error in [
        ResolveError::Timeout,
        ResolveError::AllFailed,
        ResolveError::Overloaded,
    ] {
        let h = Harness::denying(fake(Err(error)), &[]);
        let (outcome, m) = h
            .handle(&QueryBuilder::new("example.com", 1).id(9).build())
            .await;
        assert_eq!(outcome, Outcome::Reply);
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail, "{error}");
        assert!(m.metadata.id == 9 && m.answers.is_empty());
        let events = h.events.0.borrow();
        assert_eq!((events[0].0, events[0].1), (Status::ServFail, 2));
    }
}

// ---- The blocked path (row 3) ----

#[tokio::test(flavor = "local")]
async fn a_blocked_query_never_reaches_the_resolver() {
    let h = Harness::denying(fake(Ok(upstream_reply("ads.test."))), &["ads.test"]);
    let q = QueryBuilder::new("Ads.Test", 1)
        .id(0x4242)
        .edns(1232, false)
        .build();
    let (outcome, m) = h.handle(&q).await;
    assert_eq!((outcome, h.calls()), (Outcome::Reply, 0));
    assert_eq!(m.metadata.id, 0x4242);
    assert_eq!(m.queries[0].name().to_ascii(), "Ads.Test.");
    assert_eq!(m.answers[0].data, RData::A(A::new(0, 0, 0, 0)));
    assert_eq!(m.answers[0].ttl, 2);
    let edns = m.edns.unwrap();
    assert_eq!(edns.max_payload(), 1232);
    assert!(edns.options().get(EdnsCode::from(15)).is_some(), "EDE");
    let events = h.events.0.borrow();
    assert_eq!(
        events[0],
        (
            Status::Blocked(BlockReason::ExactDeny),
            0,
            None,
            "ads.test".into()
        )
    );
}

#[tokio::test(flavor = "local")]
async fn ip_mode_answers_with_the_arrival_address() {
    let mut b = PolicyBuilder::new();
    b.deny_exact("ads.test").unwrap();
    b.reply(ReplySettings {
        mode: BlockingMode::Ip,
        ..ReplySettings::default()
    });
    let h = Harness::new(fake(Err(ResolveError::Timeout)), b.build().unwrap());
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
    let (_, m) = h
        .handle_from(&QueryBuilder::new("ads.test", 1).build(), v4)
        .await;
    assert_eq!(m.answers[0].data, RData::A(A::new(192, 168, 1, 2)));
    let v6: Ipv6Addr = "fd00::2".parse().unwrap();
    let (_, m) = h
        .handle_from(&QueryBuilder::new("ads.test", 28).build(), IpAddr::V6(v6))
        .await;
    assert_eq!(m.answers[0].data, RData::AAAA(AAAA(v6)));
}

#[tokio::test(flavor = "local")]
async fn special_domains_are_answered_locally() {
    let h = Harness::denying(fake(Ok(upstream_reply("use-application-dns.net."))), &[]);
    let (_, m) = h
        .handle(&QueryBuilder::new("use-application-dns.net", 1).build())
        .await;
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(h.calls(), 0);
    let reason = BlockReason::Special(SpecialDomain::MozillaCanary);
    assert_eq!(h.statuses(), [Status::Blocked(reason)]);
}

#[tokio::test(flavor = "local")]
async fn a_swapped_snapshot_applies_to_the_next_query() {
    let h = Harness::denying(fake(Ok(upstream_reply("ads.test."))), &[]);
    let q = QueryBuilder::new("ads.test", 1).build();
    let (_, m) = h.handle(&q).await;
    assert_eq!(m.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    let mut b = PolicyBuilder::new();
    b.deny_exact("ads.test").unwrap();
    h.policy.store(Arc::new(b.build().unwrap()));
    let (_, m) = h.handle(&q).await;
    assert_eq!(m.answers[0].data, RData::A(A::new(0, 0, 0, 0)));
    assert_eq!(h.calls(), 1);
    assert_eq!(
        h.statuses(),
        [
            Status::Forwarded(ForwardReason::NotListed),
            Status::Blocked(BlockReason::ExactDeny)
        ]
    );
}
