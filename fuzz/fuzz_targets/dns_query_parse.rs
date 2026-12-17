//! Hostile bytes through the query path: parse (incl. the record walk and OPT) → key →
//! error replies (SPEC-dns-wire §6).
//! Any panic, hang or out-of-memory is a bug.

#![no_main]

use fenrir_dns_wire::{QueryView, Rcode, write_error_response, write_formerr};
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
    }
});
