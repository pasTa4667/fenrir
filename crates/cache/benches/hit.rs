//! The cost of a cache hit and an insert (SPEC §9, M3.8): `Cache::get` copies the stored
//! reply and ages its TTLs; `insert` walks the reply and stores it.
//!
//! Run with `cargo bench -p fenrir-cache --bench hit`. Numbers go into `bench/results/`.

#![allow(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is a broken benchmark, never a crash on input"
)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use fenrir_cache::{Cache, CacheOptions};
use fenrir_dns_wire::{NameBuf, QueryKey};
use hickory_proto::op::{Edns, Message, OpCode, Query};
use hickory_proto::rr::rdata::{A, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};

fn key(name: &str) -> QueryKey {
    QueryKey {
        qname: NameBuf::from_text(name).unwrap(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
    }
}

/// A typical CDN answer: a CNAME and two A records, plus an OPT (~110 bytes).
fn reply(name: &str) -> Vec<u8> {
    let owner = Name::from_ascii(name).unwrap();
    let target = Name::from_ascii("edge.cdn.example.net.").unwrap();
    let mut m = Message::response(1, OpCode::Query);
    m.add_query(Query::query(owner.clone(), RecordType::A));
    m.add_answer(Record::from_rdata(
        owner,
        300,
        RData::CNAME(CNAME(target.clone())),
    ));
    for last in [1, 2] {
        m.add_answer(Record::from_rdata(
            target.clone(),
            60,
            RData::A(A::new(192, 0, 2, last)),
        ));
    }
    m.set_edns(Edns::new());
    m.to_vec().unwrap()
}

fn bench(c: &mut Criterion) {
    let t0 = Instant::now();
    let mut cache = Cache::new(CacheOptions::default());
    let names: Vec<String> = (0..1000).map(|i| format!("host{i}.example.com")).collect();
    for n in &names {
        cache.insert(&key(n), &reply(&format!("{n}.")), t0).unwrap();
    }
    let hit = key("host500.example.com");
    let now = t0 + Duration::from_secs(10);
    let mut out = Vec::with_capacity(4096);
    c.bench_function("cache/get hit (3 records + OPT, 1k entries)", |b| {
        b.iter(|| black_box(cache.get(black_box(&hit), now, &mut out)))
    });
    let miss = key("absent.example.com");
    c.bench_function("cache/get miss", |b| {
        b.iter(|| black_box(cache.get(black_box(&miss), now, &mut out)))
    });
    let fresh = reply("host500.example.com.");
    c.bench_function("cache/insert (replace)", |b| {
        b.iter(|| cache.insert(black_box(&hit), black_box(&fresh), now))
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
