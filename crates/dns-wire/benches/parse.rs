//! Hot-path parse cost: `QueryView::parse` + `key()` (SPEC.md §9, plan M1.24).
//!
//! Run with `cargo bench -p fenrir-dns-wire`. Numbers go into `bench/results/`.

#![allow(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is a broken benchmark, never a crash on input"
)]

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use fenrir_dns_wire::QueryView;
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

criterion_group!(benches, parse);
criterion_main!(benches);
