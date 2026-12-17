//! Hot-path cost: `QueryView::parse` + `key()` (SPEC.md §9, plan M1.24) and the blocked-
//! answer writer (plan M2.15).
//!
//! Run with `cargo bench -p fenrir-dns-wire`. Numbers go into `bench/results/`.

#![allow(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is a broken benchmark, never a crash on input"
)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use std::net::{Ipv4Addr, Ipv6Addr};

use fenrir_dns_wire::{BlockedAnswer, BlockedReply, EDE_BLOCKED, Ede, QueryView, write_blocked};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};

/// A typical stub query, as a client sends it.
fn query(name: &str, edns: bool) -> Vec<u8> {
    let mut m = Message::new(0x1234, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    if edns {
        let mut e = Edns::new();
        e.set_max_payload(1232).set_dnssec_ok(true);
        m.set_edns(e);
    }
    m.to_vec().unwrap()
}

fn parse(c: &mut Criterion) {
    let cases = [
        ("www.example.com A", query("www.example.com", false)),
        ("www.example.com A + OPT", query("www.example.com", true)),
        (
            "long name A + OPT",
            query(
                "a-fairly-long-label.with.several.labels.cdn.example-provider.net",
                true,
            ),
        ),
    ];
    let mut group = c.benchmark_group("QueryView::parse + key");
    for (label, packet) in &cases {
        group.bench_function(*label, |b| {
            b.iter(|| {
                let q = QueryView::parse(black_box(packet)).unwrap();
                black_box(q.key())
            });
        });
    }
    group.finish();
}

/// Writing a blocked reply into a reused buffer (the M2 blocked path minus policy).
fn blocked(c: &mut Criterion) {
    let null = BlockedAnswer::Address {
        v4: Some(Ipv4Addr::UNSPECIFIED),
        v6: Some(Ipv6Addr::UNSPECIFIED),
    };
    let reply = |answer, ede| BlockedReply {
        answer,
        ttl: 2,
        payload_size: 1232,
        ede,
    };
    let ede = Some(Ede {
        info_code: EDE_BLOCKED,
        text: "gravity",
    });
    let plain = query("ads.example.com", false);
    let edns = query("ads.example.com", true);
    let cases = [
        ("NULL A + AAAA, no EDNS", &plain, reply(null, None)),
        ("NULL A + AAAA + OPT + EDE", &edns, reply(null, ede)),
        (
            "NXDOMAIN + OPT + EDE",
            &edns,
            reply(BlockedAnswer::NxDomain, ede),
        ),
    ];
    let mut group = c.benchmark_group("write_blocked");
    for (label, packet, reply) in &cases {
        let q = QueryView::parse(packet).unwrap();
        let mut out = Vec::with_capacity(512);
        group.bench_function(*label, |b| {
            b.iter(|| {
                write_blocked(black_box(&q), black_box(reply), &mut out);
                black_box(out.len())
            });
        });
    }
    group.finish();
}

criterion_group!(benches, parse, blocked);
criterion_main!(benches);
