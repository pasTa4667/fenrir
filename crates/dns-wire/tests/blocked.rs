//! Blocked-answer synthesis (SPEC-dns-wire §5a), checked by decoding every reply with
//! hickory-proto.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test"
)]

use std::net::{Ipv4Addr, Ipv6Addr};

use fenrir_dns_wire::{BlockedAnswer, BlockedReply, QueryView, write_blocked};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

const A: u16 = 1;
const AAAA: u16 = 28;
const ANY: u16 = 255;
const TXT: u16 = 16;
const HTTPS: u16 = 65;

/// A query with RD and CD set, optionally with EDNS (payload 4096).
fn query(name: &str, qtype: u16, class: DNSClass, edns: Option<bool>) -> Vec<u8> {
    let mut m = Message::new(0xbeef, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.metadata.checking_disabled = true;
    let mut q = Query::query(Name::from_ascii(name).unwrap(), RecordType::from(qtype));
    q.set_query_class(class);
    m.add_query(q);
    if let Some(dnssec_ok) = edns {
        let mut e = Edns::new();
        e.set_max_payload(4096).set_dnssec_ok(dnssec_ok);
        m.set_edns(e);
    }
    m.to_vec().unwrap()
}

fn write(packet: &[u8], answer: BlockedAnswer) -> Vec<u8> {
    let q = QueryView::parse(packet).unwrap();
    let mut out = vec![0xaa; 7]; // stale bytes must be cleared
    let reply = BlockedReply {
        answer,
        ttl: 2,
        payload_size: 1232,
    };
    write_blocked(&q, &reply, &mut out);
    out
}

const NULL: BlockedAnswer = BlockedAnswer::Address {
    v4: Some(Ipv4Addr::UNSPECIFIED),
    v6: Some(Ipv6Addr::UNSPECIFIED),
};

#[test]
fn every_answer_kind_for_every_qtype_decodes() {
    let v4_only = BlockedAnswer::Address {
        v4: Some(Ipv4Addr::new(192, 168, 1, 2)),
        v6: None,
    };
    let v6_only = BlockedAnswer::Address {
        v4: None,
        v6: Some("fd00::2".parse().unwrap()),
    };
    let kinds = [
        (BlockedAnswer::NxDomain, ResponseCode::NXDomain, 0),
        (BlockedAnswer::NoData, ResponseCode::NoError, 0),
        (BlockedAnswer::Refused, ResponseCode::Refused, 0),
        (NULL, ResponseCode::NoError, 2),
        (v4_only, ResponseCode::NoError, 1),
        (v6_only, ResponseCode::NoError, 1),
    ];
    for qtype in [A, AAAA, ANY, TXT, HTTPS] {
        for (answer, rcode, records) in kinds {
            let packet = query("ads.example.com", qtype, DNSClass::IN, None);
            let m = Message::from_vec(&write(&packet, answer)).unwrap();
            let ctx = format!("{answer:?} for qtype {qtype}");
            let h = &m.metadata;
            assert_eq!(h.id, 0xbeef, "{ctx}");
            assert_eq!(h.message_type, MessageType::Response, "{ctx}");
            assert_eq!(h.response_code, rcode, "{ctx}");
            assert_eq!(h.authoritative, records > 0, "AA, {ctx}");
            assert!(
                h.recursion_available && h.recursion_desired && h.checking_disabled,
                "{ctx}"
            );
            assert!(!h.authentic_data && !h.truncation, "{ctx}");
            assert_eq!(m.queries.len(), 1, "{ctx}");
            assert_eq!(m.queries[0].query_type(), RecordType::from(qtype), "{ctx}");
            assert_eq!(m.answers.len(), records, "{ctx}");
            assert!(
                m.authorities.is_empty() && m.additionals.is_empty(),
                "no SOA, {ctx}"
            );
            assert!(m.edns.is_none(), "no OPT without a client OPT, {ctx}");
            for r in &m.answers {
                assert_eq!(r.name.to_ascii(), "ads.example.com.", "{ctx}");
                assert_eq!((r.ttl, r.dns_class), (2, DNSClass::IN), "{ctx}");
            }
        }
    }
}

#[test]
fn address_records_carry_the_given_addresses_in_order() {
    let answer = BlockedAnswer::Address {
        v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
        v6: Some("fd00::1".parse().unwrap()),
    };
    let m = Message::from_vec(&write(&query("x.test", ANY, DNSClass::IN, None), answer)).unwrap();
    let data: Vec<_> = m.answers.iter().map(|r| r.data.clone()).collect();
    assert!(matches!(&data[0], RData::A(a) if a.0 == Ipv4Addr::new(10, 0, 0, 1)));
    assert!(matches!(&data[1], RData::AAAA(a) if a.0 == "fd00::1".parse::<Ipv6Addr>().unwrap()));
}

#[test]
fn an_address_answer_without_addresses_is_nodata() {
    let empty = BlockedAnswer::Address { v4: None, v6: None };
    let m = Message::from_vec(&write(&query("x.test", A, DNSClass::IN, None), empty)).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.answers.is_empty() && !m.metadata.authoritative);
}

#[test]
fn the_question_is_echoed_byte_for_byte() {
    let packet = query("AdS.ExAmPlE.CoM", A, DNSClass::IN, None);
    let out = write(&packet, NULL);
    let question_len = packet.len() - 12;
    assert_eq!(out[12..12 + question_len], packet[12..]);
    let m = Message::from_vec(&out).unwrap();
    assert_eq!(m.answers[0].name.to_ascii(), "AdS.ExAmPlE.CoM.");
}

#[test]
fn another_class_gets_nodata_instead_of_addresses() {
    let m = Message::from_vec(&write(&query("x.test", A, DNSClass::CH, None), NULL)).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert!(m.answers.is_empty() && !m.metadata.authoritative);
    let nx = write(
        &query("x.test", A, DNSClass::CH, None),
        BlockedAnswer::NxDomain,
    );
    let m = Message::from_vec(&nx).unwrap();
    assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
}

#[test]
fn an_edns_query_gets_an_opt_with_our_size_and_its_do_bit() {
    for dnssec_ok in [false, true] {
        let packet = query("x.test", A, DNSClass::IN, Some(dnssec_ok));
        let m = Message::from_vec(&write(&packet, NULL)).unwrap();
        let edns = m.edns.as_ref().expect("OPT");
        assert_eq!(edns.max_payload(), 1232);
        assert_eq!(edns.flags().dnssec_ok, dnssec_ok);
        assert_eq!((edns.version(), m.answers.len()), (0, 2));
    }
}

#[test]
fn the_largest_reply_fits_in_512_bytes() {
    // 253-byte name: four 63-byte labels minus two bytes.
    let label = "a".repeat(63);
    let name = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(name.len(), 253);
    let out = write(&query(&name, ANY, DNSClass::IN, Some(true)), NULL);
    assert!(out.len() < 512, "{} bytes", out.len());
    Message::from_vec(&out).unwrap();
}
