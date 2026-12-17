//! Blocklist lookup cost at 1M entries (SPEC-blocklist §8, plan M2.5).
//!
//! Run with `cargo bench -p fenrir-blocklist`. Numbers go into `bench/results/`.

#![allow(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is a broken benchmark, never a crash on input"
)]

use std::hint::black_box;
use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use fenrir_blocklist::{AdlistId, Blocklist, BlocklistBuilder, EntryKind};

const ENTRIES: u32 = 1_000_000;

/// 1M synthetic names in 50 adlists; every 10th is an ABP suffix entry if `suffix`.
fn gravity(suffix: bool) -> Blocklist {
    let start = Instant::now();
    let mut b = BlocklistBuilder::new();
    for i in 0..ENTRIES {
        let name = format!("host{i}.tracker{}.example", i % 5000);
        let kind = if suffix && i % 10 == 0 {
            EntryKind::Suffix
        } else {
            EntryKind::Exact
        };
        b.add(&name, kind, AdlistId(u16::try_from(i % 50).unwrap()))
            .unwrap();
    }
    let bytes = b.build().unwrap();
    eprintln!(
        "gravity ({}): {} entries, {} bytes ({:.1} MiB), built in {:.2?}",
        if suffix {
            "with suffix entries"
        } else {
            "exact only"
        },
        ENTRIES,
        bytes.len(),
        bytes.len() as f64 / (1024.0 * 1024.0),
        start.elapsed()
    );
    Blocklist::from_bytes(bytes).unwrap()
}

fn lookup(c: &mut Criterion) {
    let exact = gravity(false);
    c.bench_function("lookup/exact hit (1M, exact only)", |b| {
        b.iter(|| black_box(&exact).lookup(black_box("host777.tracker777.example")))
    });
    c.bench_function("lookup/miss (1M, exact only)", |b| {
        b.iter(|| black_box(&exact).lookup(black_box("www.example.com")))
    });
    let mixed = gravity(true);
    c.bench_function("lookup/exact hit (1M, with suffix entries)", |b| {
        b.iter(|| black_box(&mixed).lookup(black_box("host777.tracker777.example")))
    });
    // 5 labels: one exact search plus 5 suffix searches, all misses.
    c.bench_function("lookup/miss walking 5 suffixes (1M)", |b| {
        b.iter(|| black_box(&mixed).lookup(black_box("a.b.c.d.example")))
    });
}

criterion_group!(benches, lookup);
criterion_main!(benches);
