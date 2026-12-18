//! Hostile bytes through the query path: parse (incl. the record walk and OPT) → key →
//! error replies and blocked replies (SPEC-dns-wire §5a, §6) → name text round trip (§5b).
//! Any panic, hang or out-of-memory is a bug.

#![no_main]

use std::net::{Ipv4Addr, Ipv6Addr};

use fenrir_dns_wire::{
    BlockedAnswer, BlockedReply, EDE_BLOCKED, Ede, NameBuf, QueryView, Rcode, TextNameError,
    write_blocked, write_error_response, write_formerr,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|packet: &[u8]| {
    let mut out = Vec::new();
    let formerr = write_formerr(packet, &mut out);
    if let Ok(q) = QueryView::parse(packet) {
        // A parsed packet that is not a response always gets a FORMERR.
        assert!(q.header().qr || formerr);
        let edns = q.edns();
        assert_eq!(q.key().dnssec_ok, edns.is_some_and(|e| e.dnssec_ok));
        let _ = q.is_signed();
        for rcode in [
            Rcode::NoError,
            Rcode::ServFail,
            Rcode::Refused,
            Rcode::BadVers,
        ] {
            let written = write_error_response(&q, rcode, &mut out).is_ok();
            assert_eq!(written, rcode != Rcode::BadVers || edns.is_some());
            if written {
                // The reply echoes the header and question, plus an 11-byte OPT with EDNS.
                let opt = if edns.is_some() { 11 } else { 0 };
                assert_eq!(out.len(), q.question_end() + opt);
                let reply = QueryView::parse(&out);
                assert!(reply.is_ok());
                assert_eq!(reply.ok().and_then(|r| r.edns()).is_some(), edns.is_some());
            }
        }
        // Every blocked reply is a well-formed message that fits in 512 bytes.
        let null = BlockedAnswer::Address {
            v4: Some(Ipv4Addr::UNSPECIFIED),
            v6: Some(Ipv6Addr::UNSPECIFIED),
        };
        for answer in [
            null,
            BlockedAnswer::NxDomain,
            BlockedAnswer::NoData,
            BlockedAnswer::Refused,
        ] {
            let ede = Some(Ede {
                info_code: EDE_BLOCKED,
                text: "denylist",
            });
            write_blocked(
                &q,
                &BlockedReply {
                    answer,
                    ttl: 2,
                    payload_size: 1232,
                    ede,
                },
                &mut out,
            );
            assert!(out.len() < 512);
            let reply = QueryView::parse(&out);
            assert!(reply.is_ok());
            assert_eq!(
                reply.ok().map(|r| r.qname().clone()),
                Some(q.qname().clone())
            );
        }
        let local = fenrir_dns_wire::LocalRecord {
            name: q.qname().clone(),
            data: fenrir_dns_wire::LocalData::Ptr(q.qname().clone()),
            ttl: 60,
        };
        assert!(fenrir_dns_wire::write_local(&q, &[local], 1232, &mut out));
        assert!(QueryView::parse(&out).is_ok());
        // A parsed name survives the text form.
        match NameBuf::from_text(q.qname().as_str()) {
            Ok(name) => assert_eq!(&name, q.qname()),
            Err(e) => assert!(q.qname().as_str().is_empty() && e == TextNameError::Empty),
        }
    }
});
