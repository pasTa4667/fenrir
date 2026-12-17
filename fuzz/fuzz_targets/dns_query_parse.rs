//! Hostile bytes through the query path: parse → key → error replies (SPEC-dns-wire §6).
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
        let _key = q.key();
        for rcode in [
            Rcode::NoError,
            Rcode::ServFail,
            Rcode::Refused,
            Rcode::BadVers,
        ] {
            if write_error_response(&q, rcode, &mut out).is_ok() {
                // The reply echoes the header and the question, nothing else.
                assert_eq!(out.len(), q.question_end());
                assert!(QueryView::parse(&out).is_ok());
            }
        }
    }
});
