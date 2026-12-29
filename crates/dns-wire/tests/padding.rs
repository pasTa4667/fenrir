//! What encrypted transports need (SPEC-dns-wire §5d), checked against hickory-proto.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers: a panic is a failed test"
)]

use fenrir_dns_wire::{
    QueryKey, QueryView, addresses, age_ttls, strip_padding, write_padded_query, write_query,
};
use fenrir_testkit::QueryBuilder;
use hickory_proto::op::{Edns, Message, OpCode, Query};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use proptest::prelude::*;

fn key(name: &str) -> QueryKey {
    QueryView::parse(&QueryBuilder::new(name, 1).edns(1232, true).build())
        .unwrap()
        .key()
}

/// A name of exactly `len` characters, in labels of up to 51.
fn name(len: usize) -> String {
    let mut name: Vec<u8> = vec![b'a'; len];
    for dot in (50..len.saturating_sub(1)).step_by(51) {
        name[dot] = b'.';
    }
    String::from_utf8(name).unwrap()
}

#[test]
fn every_name_length_is_padded_to_a_multiple_of_128() {
    let mut lengths = Vec::new();
    for len in 1..=253 {
        let key = key(&name(len));
        let (mut plain, mut padded) = (Vec::new(), vec![9; 7]);
        write_query(&key, &mut plain);
        write_padded_query(&key, &mut padded);
        assert_eq!(padded.len() % 128, 0, "{len}");
        assert!(
            padded.len() < plain.len() + 4 + 128,
            "{len}: no more than needed"
        );
        // The same query for both parsers, apart from the option.
        assert_eq!(QueryView::parse(&padded).unwrap().key(), key);
        let m = Message::from_vec(&padded).unwrap();
        assert_eq!(m.queries, Message::from_vec(&plain).unwrap().queries);
        let edns = m.edns.unwrap();
        assert!(edns.flags().dnssec_ok && edns.max_payload() == 1232);
        let options = edns.options().as_ref();
        assert!(options.len() == 1 && options[0].0 == EdnsCode::Padding);
        lengths.push(padded.len());
    }
    lengths.dedup();
    assert_eq!(lengths, [128, 256, 384]);
}

fn reply(options: &[(u16, Vec<u8>)], ttl: u32) -> Vec<u8> {
    let (owner, target) = (
        Name::from_ascii("www.a.test.").unwrap(),
        Name::from_ascii("cdn.a.test.").unwrap(),
    );
    let mut m = Message::response(0, OpCode::Query);
    m.add_query(Query::query(owner.clone(), RecordType::A));
    let cname = RData::CNAME(CNAME(target.clone()));
    m.add_answer(Record::from_rdata(owner, ttl, cname));
    let v4 = RData::A(A::new(192, 0, 2, 7));
    m.add_answer(Record::from_rdata(target.clone(), 300, v4));
    let v6 = RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));
    m.add_answer(Record::from_rdata(target.clone(), 300, v6));
    let glue = RData::A(A::new(192, 0, 2, 99));
    m.add_additional(Record::from_rdata(target, 300, glue));
    let mut edns = Edns::new();
    for (code, data) in options {
        let option = EdnsOption::Unknown(*code, data.clone());
        edns.options_mut().insert(option);
    }
    m.set_edns(edns);
    m.to_vec().unwrap()
}

#[test]
fn padding_is_removed_and_other_options_stay() {
    let cookie = (10, vec![7; 8]);
    let expected = reply(std::slice::from_ref(&cookie), 60);
    for options in [
        vec![cookie.clone(), (12, vec![0; 200])],
        vec![(12, vec![0; 200]), cookie.clone()],
        vec![cookie.clone(), (12, vec![])],
    ] {
        let mut packet = reply(&options, 60);
        assert_eq!(strip_padding(&mut packet), Ok(true));
        assert_eq!(packet, expected);
        assert_eq!(strip_padding(&mut packet), Ok(false));
        assert_eq!(packet, expected);
    }
    // No OPT, and a record behind the OPT: nothing to do.
    let mut none = QueryBuilder::new("a.test", 1).build();
    assert_eq!(strip_padding(&mut none), Ok(false));
    let mut packet = reply(&[(12, vec![0; 9])], 60);
    packet.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    packet[11] += 1;
    let before = packet.clone();
    assert_eq!(strip_padding(&mut packet), Ok(false));
    assert_eq!(packet, before);
}

#[test]
fn malformed_options_are_an_error_and_change_nothing() {
    let mut packet = reply(&[(12, vec![0; 20])], 60);
    let option_length = packet.len() - 21;
    assert_eq!(packet[option_length], 20);
    packet[option_length] = 21;
    let before = packet.clone();
    assert!(strip_padding(&mut packet).is_err());
    assert_eq!(packet, before);
}

#[test]
fn age_lowers_every_ttl_but_not_below_zero() {
    let mut packet = reply(&[], 60);
    let edns = Message::from_vec(&packet).unwrap().edns;
    age_ttls(&mut packet, 100).unwrap();
    let m = Message::from_vec(&packet).unwrap();
    let ttls: Vec<u32> = m.answers.iter().map(|r| r.ttl).collect();
    assert_eq!(ttls, [0, 200, 200]);
    assert_eq!((m.additionals[0].ttl, m.edns), (200, edns));
    assert!(age_ttls(&mut [0; 5], 1).is_err());
}

#[test]
fn addresses_come_from_the_answer_section_only() {
    let found = addresses(&reply(&[], 60)).unwrap();
    let expected: [std::net::IpAddr; 2] =
        ["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()];
    assert_eq!(found, expected);
    assert!(addresses(&[1, 2, 3]).is_err());
}

proptest! {
    #[test]
    fn stripping_any_options_agrees_with_hickory(
        options in prop::collection::vec((9_u16..16, prop::collection::vec(any::<u8>(), 0..40)), 0..6)
    ) {
        let mut packet = reply(&options, 60);
        let had_padding = Message::from_vec(&packet).unwrap().edns.unwrap()
            .options().as_ref().iter().any(|o| o.0 == EdnsCode::Padding);
        prop_assert_eq!(strip_padding(&mut packet), Ok(had_padding));
        let others: Vec<_> = options.into_iter().filter(|o| o.0 != 12).collect();
        prop_assert_eq!(packet, reply(&others, 60));
    }
}
