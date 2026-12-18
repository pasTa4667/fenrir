//! `Cache` with an injected clock (SPEC-cache §7): hits, TTL aging, expiry, the byte
//! budget and LRU order.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test"
)]

use std::time::{Duration, Instant};

use fenrir_cache::{Cache, CacheOptions, CacheStats, Skip};
use fenrir_dns_wire::{NameBuf, QueryKey};
use hickory_proto::op::{Edns, Message, OpCode, Query};
use hickory_proto::rr::rdata::{A, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use proptest::prelude::*;

fn key(name: &str) -> QueryKey {
    QueryKey {
        qname: NameBuf::from_text(name).unwrap(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
    }
}

/// A reply for `name` A: one A record per TTL, plus an OPT.
fn reply(name: &str, ttls: &[u32]) -> Vec<u8> {
    let owner = Name::from_ascii(name).unwrap();
    let mut m = Message::response(0x4242, OpCode::Query);
    m.add_query(Query::query(owner.clone(), RecordType::A));
    for (i, &ttl) in ttls.iter().enumerate() {
        let last = u8::try_from(i + 1).unwrap();
        m.add_answer(Record::from_rdata(
            owner.clone(),
            ttl,
            RData::A(A::new(192, 0, 2, last)),
        ));
    }
    m.set_edns(Edns::new());
    m.to_vec().unwrap()
}

fn answer_ttls(wire: &[u8]) -> Vec<u32> {
    Message::from_vec(wire)
        .unwrap()
        .answers
        .iter()
        .map(|r| r.ttl)
        .collect()
}

fn cache(capacity: usize) -> Cache {
    Cache::new(CacheOptions {
        capacity,
        ..CacheOptions::default()
    })
}

const SEC: Duration = Duration::from_secs(1);

#[test]
fn hit_returns_the_reply_and_miss_leaves_out_alone() {
    let mut c = cache(1 << 20);
    let t0 = Instant::now();
    let r = reply("example.com.", &[300]);
    let mut out = vec![7; 3];
    assert!(!c.get(&key("example.com"), t0, &mut out));
    assert_eq!(out, [7; 3], "a miss doesn't touch out");
    c.insert(&key("example.com"), &r, t0).unwrap();
    assert!(c.get(&key("example.com"), t0, &mut out));
    assert_eq!(out, r, "age 0: byte for byte");
    assert!(!c.get(&key("example.org"), t0, &mut out));
    let s = c.stats();
    assert_eq!((s.hits, s.misses, s.inserted), (1, 2, 1));
    assert_eq!(c.len(), 1);
}

#[test]
fn ttls_age_and_the_entry_expires_with_its_shortest_ttl() {
    let mut c = cache(1 << 20);
    let t0 = Instant::now();
    c.insert(&key("a.example"), &reply("a.example.", &[300, 60]), t0)
        .unwrap();
    let mut out = Vec::new();
    // TTLs are capped at the lifetime (60), then aged in whole seconds.
    for (elapsed, expected) in [
        (Duration::ZERO, [60, 60]),
        (SEC, [59, 59]),
        (SEC * 59 + SEC / 2, [1, 1]),
    ] {
        assert!(c.get(&key("a.example"), t0 + elapsed, &mut out));
        assert_eq!(answer_ttls(&out), expected, "{elapsed:?}");
    }
    assert!(!c.get(&key("a.example"), t0 + SEC * 60, &mut out));
    assert!(c.is_empty(), "an expired entry is removed");
    assert_eq!(c.stats().expired, 1);
    assert_eq!(c.bytes(), 0);
}

#[test]
fn max_ttl_caps_lifetime_and_client_ttls() {
    let mut c = Cache::new(CacheOptions {
        max_ttl: 10,
        ..CacheOptions::default()
    });
    let t0 = Instant::now();
    c.insert(&key("a.example"), &reply("a.example.", &[86_400]), t0)
        .unwrap();
    let mut out = Vec::new();
    assert!(c.get(&key("a.example"), t0 + SEC * 3, &mut out));
    assert_eq!(answer_ttls(&out), [7]);
    assert!(!c.get(&key("a.example"), t0 + SEC * 10, &mut out));
}

#[test]
fn a_clock_going_backwards_counts_as_age_zero() {
    let mut c = cache(1 << 20);
    let t0 = Instant::now() + SEC * 5;
    c.insert(&key("a.example"), &reply("a.example.", &[30]), t0)
        .unwrap();
    let mut out = Vec::new();
    assert!(c.get(&key("a.example"), t0 - SEC * 5, &mut out));
    assert_eq!(answer_ttls(&out), [30]);
}

#[test]
fn zero_and_top_bit_ttls_are_not_cached() {
    let mut c = cache(1 << 20);
    let t0 = Instant::now();
    for ttls in [&[0][..], &[300, 0], &[0x8000_0000]] {
        assert_eq!(
            c.insert(&key("a.example"), &reply("a.example.", ttls), t0),
            Err(Skip::ZeroTtl),
            "{ttls:?}"
        );
    }
    assert_eq!(c.stats().skipped, 3);
    assert!(c.is_empty());
}

#[test]
fn replacing_a_key_keeps_one_entry() {
    let mut c = cache(1 << 20);
    let t0 = Instant::now();
    c.insert(&key("a.example"), &reply("a.example.", &[100]), t0)
        .unwrap();
    let bytes = c.bytes();
    let newer = reply("a.example.", &[200]);
    c.insert(&key("a.example"), &newer, t0 + SEC).unwrap();
    assert_eq!((c.len(), c.bytes()), (1, bytes));
    let mut out = Vec::new();
    assert!(c.get(&key("a.example"), t0 + SEC, &mut out));
    assert_eq!(out, newer);
}

#[test]
fn do_and_cd_get_their_own_entries() {
    let mut c = cache(1 << 20);
    let t0 = Instant::now();
    let plain = key("a.example");
    let dnssec = QueryKey {
        dnssec_ok: true,
        ..plain.clone()
    };
    let cd = QueryKey {
        checking_disabled: true,
        ..plain.clone()
    };
    c.insert(&dnssec, &reply("a.example.", &[100]), t0).unwrap();
    let mut out = Vec::new();
    assert!(!c.get(&plain, t0, &mut out) && !c.get(&cd, t0, &mut out));
    assert!(c.get(&dnssec, t0, &mut out));
}

#[test]
fn sieve_evicts_in_insertion_order_but_spares_visited_entries() {
    let t0 = Instant::now();
    let name = |n: &str| format!("{n}.example");
    let r = |n: &str| reply(&format!("{n}.example."), &[300]);
    // Measure one entry's cost, then size the cache for exactly 8 of them (the per-entry cap
    // is capacity / 8).
    let mut probe = cache(1 << 20);
    probe.insert(&key("a.example"), &r("a"), t0).unwrap();
    let cost = probe.bytes();
    let mut c = cache(cost * 8);
    for n in ["a", "b", "c", "d", "e", "f", "g", "h"] {
        c.insert(&key(&name(n)), &r(n), t0).unwrap();
    }
    let mut out = Vec::new();
    // "a" and "c" were asked for: the hand clears their bits and evicts "b", then "d".
    assert!(c.get(&key("a.example"), t0, &mut out));
    assert!(c.get(&key("c.example"), t0, &mut out));
    for n in ["i", "j"] {
        c.insert(&key(&name(n)), &r(n), t0).unwrap();
    }
    let present = |c: &Cache| {
        let names = [
            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n",
        ];
        let held = names.into_iter().filter(|n| c.contains(&key(&name(n))));
        held.collect::<Vec<_>>()
    };
    assert_eq!(present(&c), ["a", "c", "e", "f", "g", "h", "i", "j"]);
    // The hand moves on from "e"; "a" and "c" stay behind it, while newer entries go.
    for n in ["k", "l", "m", "n"] {
        c.insert(&key(&name(n)), &r(n), t0).unwrap();
    }
    assert_eq!(present(&c), ["a", "c", "i", "j", "k", "l", "m", "n"]);
    assert_eq!(c.stats().evicted, 6);
    assert!(c.bytes() <= cost * 8);
}

#[test]
fn too_large_and_disabled() {
    let t0 = Instant::now();
    let big = reply("a.example.", &[300; 40]);
    let mut c = cache(4096);
    assert_eq!(c.insert(&key("a.example"), &big, t0), Err(Skip::TooLarge));
    let mut off = cache(0);
    assert_eq!(
        off.insert(&key("a.example"), &reply("a.example.", &[1]), t0),
        Err(Skip::Disabled)
    );
    assert!(!off.get(&key("a.example"), t0, &mut Vec::new()));
    assert_eq!(off.stats().skipped, 1);
}

#[test]
fn cname_chains_age_every_record() {
    let mut m = Message::response(1, OpCode::Query);
    let www = Name::from_ascii("www.example.").unwrap();
    let cdn = Name::from_ascii("cdn.example.").unwrap();
    m.add_query(Query::query(www.clone(), RecordType::A));
    m.add_answer(Record::from_rdata(
        www,
        50,
        RData::CNAME(CNAME(cdn.clone())),
    ));
    m.add_answer(Record::from_rdata(cdn, 20, RData::A(A::new(192, 0, 2, 1))));
    let mut c = cache(1 << 20);
    let t0 = Instant::now();
    c.insert(&key("www.example"), &m.to_vec().unwrap(), t0)
        .unwrap();
    let mut out = Vec::new();
    assert!(c.get(&key("www.example"), t0 + SEC * 5, &mut out));
    assert_eq!(answer_ttls(&out), [15, 15]);
}

proptest! {
    /// Random inserts and gets never exceed the budget, and the counters add up.
    #[test]
    fn the_budget_is_never_exceeded(ops in prop::collection::vec((0u8..40, 1u32..600, 0u8..4, any::<bool>()), 1..300)) {
        let capacity = 12_000;
        let mut c = cache(capacity);
        let t0 = Instant::now();
        let mut out = Vec::new();
        let (mut gets, mut inserts) = (0, 0);
        for (i, (n, ttl, records, get)) in ops.into_iter().enumerate() {
            let now = t0 + SEC * u32::try_from(i).unwrap();
            let name = format!("n{n}.example");
            if get {
                gets += 1;
                c.get(&key(&name), now, &mut out);
            } else {
                inserts += 1;
                let ttls = vec![ttl; usize::from(records) + 1];
                let _ = c.insert(&key(&name), &reply(&format!("{name}."), &ttls), now);
            }
            prop_assert!(c.bytes() <= capacity);
        }
        let s: CacheStats = c.stats();
        prop_assert_eq!(s.hits + s.misses, gets);
        prop_assert_eq!(s.inserted + s.skipped, inserts);
        prop_assert!(c.len() as u64 <= s.inserted);
    }
}
