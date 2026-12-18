//! Hostile bytes through the reply path: response match → record walk → OPT edits → the
//! cache's reply walker (SPEC-dns-wire §5c, §6). Any panic, hang or out-of-memory is a bug; so is a broken invariant.

#![no_main]

use fenrir_dns_wire::{
    QueryView, patch_id, response_matches, restore_question_case, set_opt_payload, strip_opt,
    walk_reply,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|packet: &[u8]| {
    // Match against the packet's own question, as if it were the reply to it.
    if let Ok(q) = QueryView::parse(packet) {
        if let Ok(chain) = fenrir_dns_wire::cname_chain(packet, q.qname()) {
            assert!(chain.iter().count() <= 16);
            assert!(chain.iter().all(|target| target != q.qname()));
        }
        let h = q.header();
        let matches = response_matches(packet, h.id, &q.key());
        assert_eq!(matches, h.qr && h.opcode == 0);
        assert!(!response_matches(packet, h.id.wrapping_add(1), &q.key()));
        let mut copy = packet.to_vec();
        let restored = restore_question_case(&mut copy, &q);
        assert_eq!(restored, h.qr);
        assert_eq!(
            copy, packet,
            "the case restored from itself changes nothing"
        );
    }

    // The payload edit only ever touches OPT's CLASS, and fails without changing anything.
    let mut sized = packet.to_vec();
    match set_opt_payload(&mut sized, 1232) {
        Ok(true) => {
            assert_eq!(sized.len(), packet.len());
            let changed = sized.iter().zip(packet).filter(|(a, b)| a != b).count();
            assert!(changed <= 2);
        }
        Ok(false) | Err(_) => assert_eq!(sized, packet),
    }

    // Stripping removes the OPT for good, keeps the prefix byte for byte (except ARCOUNT),
    // and fails without changing anything.
    let mut stripped = packet.to_vec();
    let before = packet.len();
    match strip_opt(&mut stripped) {
        Ok(true) => {
            assert!(stripped.len() < before);
            assert_eq!(stripped[..10], packet[..10]);
            assert_eq!(stripped[12..], packet[12..stripped.len()]);
            assert_eq!(strip_opt(&mut stripped), Ok(false));
        }
        Ok(false) | Err(_) => assert_eq!(stripped, packet),
    }

    // The cache's walk validates what `strip_opt` validates (plus SOA RDATA), and its TTL
    // offsets are in order, inside the packet, one per non-OPT record.
    let mut offsets = Vec::new();
    if let Ok(info) = walk_reply(packet, &mut offsets) {
        assert!(strip_opt(&mut packet.to_vec()).is_ok());
        assert!(offsets.windows(2).all(|w| w[0] < w[1]));
        assert!(offsets.iter().all(|&o| usize::from(o) + 4 <= packet.len()));
        let h = info.header;
        let records = usize::from(h.ancount) + usize::from(h.nscount) + usize::from(h.arcount);
        assert_eq!(offsets.len() + usize::from(info.edns.is_some()), records);
        assert_eq!(info.min_ttl.is_some(), !offsets.is_empty());
    }

    let mut id = packet.to_vec();
    if patch_id(&mut id, 0xabcd) {
        assert_eq!(id[2..], packet[2..]);
    }
});
