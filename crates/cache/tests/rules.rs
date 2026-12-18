//! What is cached and for how long (SPEC-cache §5): negative caching (RFC 2308) and every
//! reply that must never be reused.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test"
)]

use std::time::{Duration, Instant};

use fenrir_cache::{Cache, CacheOptions, Skip};
use fenrir_dns_wire::{NameBuf, QueryKey};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, CNAME, NS, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};

const SEC: Duration = Duration::from_secs(1);

fn key() -> QueryKey {
    QueryKey {
        qname: NameBuf::from_text("www.example.com").unwrap(),
        qtype: 1,
        qclass: 1,
        dnssec_ok: false,
        checking_disabled: false,
    }
}

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn soa(ttl: u32, minimum: u32) -> Record {
    let rdata = SOA::new(
        name("ns.example.com."),
        name("host.example.com."),
        1,
        7200,
        900,
        1_209_600,
        minimum,
    );
    Record::from_rdata(name("example.com."), ttl, RData::SOA(rdata))
}

fn a(ttl: u32) -> Record {
    Record::from_rdata(
        name("www.example.com."),
        ttl,
        RData::A(A::new(192, 0, 2, 1)),
    )
}

/// A response to `www.example.com` A with `rcode`, `answers` and `authority`.
fn msg(rcode: ResponseCode, answers: Vec<Record>, authority: Vec<Record>) -> Message {
    let mut m = Message::response(9, OpCode::Query);
    m.metadata.response_code = rcode;
    m.add_query(Query::query(name("www.example.com."), RecordType::A));
    m.add_answers(answers);
    m.add_authorities(authority);
    m
}

fn insert(options: CacheOptions, m: &Message) -> (Cache, Result<(), Skip>) {
    let mut c = Cache::new(options);
    let r = c.insert(&key(), &m.to_vec().unwrap(), Instant::now());
    (c, r)
}

/// The lifetime an inserted reply got: the first second at which it's a miss.
fn lifetime(options: CacheOptions, m: &Message) -> u32 {
    let mut c = Cache::new(options);
    let t0 = Instant::now();
    c.insert(&key(), &m.to_vec().unwrap(), t0).unwrap();
    let mut out = Vec::new();
    (1..100_000)
        .find(|&s| !c.get(&key(), t0 + SEC * s, &mut out))
        .unwrap()
}

#[test]
fn nxdomain_and_nodata_live_for_the_soa_negative_ttl() {
    let o = CacheOptions::default();
    for rcode in [ResponseCode::NXDomain, ResponseCode::NoError] {
        // min(SOA TTL, MINIMUM), whichever is smaller.
        assert_eq!(lifetime(o, &msg(rcode, vec![], vec![soa(900, 60)])), 60);
        assert_eq!(lifetime(o, &msg(rcode, vec![], vec![soa(30, 600)])), 30);
    }
}

#[test]
fn negative_lifetime_is_capped() {
    let o = CacheOptions {
        negative_max_ttl: 20,
        ..CacheOptions::default()
    };
    let m = msg(ResponseCode::NXDomain, vec![], vec![soa(3600, 3600)]);
    assert_eq!(lifetime(o, &m), 20);
    // The positive cap doesn't apply to negative answers, and vice versa.
    let o = CacheOptions {
        max_ttl: 5,
        ..CacheOptions::default()
    };
    assert_eq!(lifetime(o, &m), 3600);
    assert_eq!(
        lifetime(o, &msg(ResponseCode::NoError, vec![a(300)], vec![])),
        5
    );
}

#[test]
fn a_cname_into_nxdomain_counts_the_cname_ttl() {
    let cname = Record::from_rdata(
        name("www.example.com."),
        15,
        RData::CNAME(CNAME(name("gone.example.com."))),
    );
    let m = msg(ResponseCode::NXDomain, vec![cname], vec![soa(900, 60)]);
    assert_eq!(lifetime(CacheOptions::default(), &m), 15);
}

#[test]
fn a_hit_ages_the_soa_ttl_within_the_negative_ttl() {
    let mut c = Cache::new(CacheOptions::default());
    let t0 = Instant::now();
    let m = msg(ResponseCode::NXDomain, vec![], vec![soa(900, 60)]);
    c.insert(&key(), &m.to_vec().unwrap(), t0).unwrap();
    let mut out = Vec::new();
    assert!(c.get(&key(), t0 + SEC * 10, &mut out));
    let hit = Message::from_vec(&out).unwrap();
    assert_eq!(hit.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(hit.authorities[0].ttl, 50);
}

#[test]
fn negative_answers_without_an_soa_are_not_cached() {
    let referral = Record::from_rdata(
        name("example.com."),
        3600,
        RData::NS(NS(name("ns.example.com."))),
    );
    for m in [
        msg(ResponseCode::NXDomain, vec![], vec![]),
        msg(ResponseCode::NoError, vec![], vec![]),
        msg(ResponseCode::NoError, vec![], vec![referral]),
        // An SOA in the answer section isn't a negative TTL.
        msg(ResponseCode::NXDomain, vec![soa(900, 60)], vec![]),
    ] {
        let (c, r) = insert(CacheOptions::default(), &m);
        assert_eq!(r, Err(Skip::NoSoa), "{m:?}");
        assert_eq!((c.len(), c.stats().skipped), (0, 1));
    }
}

#[test]
fn a_zero_negative_ttl_is_not_cached() {
    let m = msg(ResponseCode::NXDomain, vec![], vec![soa(900, 0)]);
    assert_eq!(insert(CacheOptions::default(), &m).1, Err(Skip::ZeroTtl));
}

#[test]
fn error_rcodes_are_not_cached() {
    for rcode in [
        ResponseCode::ServFail,
        ResponseCode::Refused,
        ResponseCode::FormErr,
        ResponseCode::NotImp,
        ResponseCode::YXDomain,
    ] {
        let m = msg(rcode, vec![a(300)], vec![soa(900, 60)]);
        assert_eq!(
            insert(CacheOptions::default(), &m).1,
            Err(Skip::Rcode),
            "{rcode:?}"
        );
    }
}

#[test]
fn an_extended_rcode_is_not_cached() {
    let mut m = msg(ResponseCode::NoError, vec![a(300)], vec![]);
    m.set_edns(Edns::new());
    let mut wire = m.to_vec().unwrap();
    // The OPT is the last record: its TTL's first byte is the extended RCODE (RFC 6891 §6.1.3).
    let opt_ttl = wire.len() - 6;
    wire[opt_ttl] = 1;
    let mut c = Cache::new(CacheOptions::default());
    assert_eq!(c.insert(&key(), &wire, Instant::now()), Err(Skip::Rcode));
    wire[opt_ttl] = 0;
    assert_eq!(c.insert(&key(), &wire, Instant::now()), Ok(()));
}

#[test]
fn truncated_replies_are_not_cached() {
    let mut m = msg(ResponseCode::NoError, vec![a(300)], vec![]);
    m.metadata.truncation = true;
    assert_eq!(insert(CacheOptions::default(), &m).1, Err(Skip::Truncated));
}

#[test]
fn malformed_replies_are_not_cached() {
    let good = msg(ResponseCode::NoError, vec![a(300)], vec![]);
    let mut query = good.clone();
    query.metadata.message_type = MessageType::Query;
    let mut status = good.clone();
    status.metadata.op_code = OpCode::Status;
    let mut no_question = good.clone();
    no_question.queries.clear();
    let mut wires: Vec<Vec<u8>> = [query, status, no_question]
        .iter()
        .map(|m| m.to_vec().unwrap())
        .collect();
    let mut trailing = good.to_vec().unwrap();
    trailing.push(0);
    wires.push(trailing);
    wires.push(vec![1, 2, 3]);
    // Another question (name or type) than the key's.
    for (qname, qtype) in [
        ("www.example.org.", RecordType::A),
        ("www.example.com.", RecordType::AAAA),
    ] {
        let mut other = good.clone();
        other.queries = vec![Query::query(name(qname), qtype)];
        wires.push(other.to_vec().unwrap());
    }
    let mut c = Cache::new(CacheOptions::default());
    for wire in wires {
        assert_eq!(
            c.insert(&key(), &wire, Instant::now()),
            Err(Skip::Malformed),
            "{wire:?}"
        );
    }
    assert!(c.is_empty());
}
