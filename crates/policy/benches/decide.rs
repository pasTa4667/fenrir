//! `PolicySnapshot::decide` with a 1M-entry gravity (plan M2.15).
//!
//! Run with `cargo bench -p fenrir-policy`. Numbers go into `bench/results/`.

#![allow(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is a broken benchmark, never a crash on input"
)]

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, BlocklistBuilder, EntryKind};
use fenrir_dns_wire::NameBuf;
use fenrir_policy::{PolicyBuilder, PolicySnapshot};

/// 1M gravity entries in 10 block adlists (every 10th an ABP suffix entry), 100 exact deny
/// entries, 20 deny regexes in the style of community lists.
fn snapshot() -> PolicySnapshot {
    let mut gravity = BlocklistBuilder::new();
    for i in 0..1_000_000u32 {
        let name = format!("host{i}.tracker{}.example", i % 5000);
        let kind = if i % 10 == 0 {
            EntryKind::Suffix
        } else {
            EntryKind::Exact
        };
        gravity
            .add(&name, kind, AdlistId(u16::try_from(i % 10).unwrap()))
            .unwrap();
    }
    let list = Blocklist::from_bytes(gravity.build().unwrap()).unwrap();
    let block: AdlistSet = (0..10).map(AdlistId).collect();
    let mut b = PolicyBuilder::new();
    b.gravity(Arc::new(list), block, AdlistSet::EMPTY);
    for i in 0..100 {
        b.deny_exact(&format!("denied{i}.example")).unwrap();
    }
    for p in [
        r"^ad([sxv]?[0-9]*|system)[_.-]([^.[:space:]]+\.){1,}|[_.-]ad([sxv]?[0-9]*|system)[_.-]",
        r"^(.+[_.-])?adse?rv(er?|ice)?s?[0-9]*[_.-]",
        r"^(.+[_.-])?telemetry[_.-]",
        r"^adtrack(er|ing)?[0-9]*[_.-]",
        r"^advert(s|is(ing|ements?))?[0-9]*[_.-]",
        r"^aff(iliat(es?|ion))?[_.-]",
        r"^analytics?[_.-]",
        r"^banners?[_.-]",
        r"^beacons?[0-9]*[_.-]",
        r"^count(ers?)?[0-9]*[_.-]",
        r"^mads\.",
        r"^pixels?[-.]",
        r"^stat(s|istics)?[0-9]*[_.-]",
        r"(\.|^)doubleclick\.net$",
        r"(\.|^)googlesyndication\.com$",
        r"(\.|^)adnxs\.com$",
        r"(\.|^)scorecardresearch\.com$",
        r"(\.|^)taboola\.com$",
        r"(\.|^)outbrain\.com$",
        r"(\.|^)criteo\.(com|net)$",
    ] {
        b.deny_regex(p).unwrap();
    }
    b.build().unwrap()
}

fn decide(c: &mut Criterion) {
    let s = snapshot();
    let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let cases = [
        ("not listed (all steps, 3 suffixes)", "www.example.com"),
        ("gravity hit", "host777.tracker777.example"),
        ("exact deny hit", "denied42.example"),
        ("regex deny hit (last step)", "x.doubleclick.net"),
    ];
    let mut group = c.benchmark_group("decide (1M gravity, 100 deny, 20 regex)");
    for (label, name) in cases {
        let name = NameBuf::from_text(name).unwrap();
        group.bench_function(label, |b| {
            b.iter(|| black_box(&s).decide(client, black_box(&name), 1))
        });
    }
    group.finish();
}

criterion_group!(benches, decide);
criterion_main!(benches);
