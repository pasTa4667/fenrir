//! Queries Fenrir sends upstream, built from a [`QueryKey`] (SPEC-upstream §2).
//!
//! The forwarder never relays the client's bytes: one canonical query per key lets many
//! clients share one upstream query (coalescing, ADR-008) and keeps client-chosen flags and
//! options out of what we send.

use crate::edns::{OPTION_PADDING, write_opt};
use crate::key::QueryKey;

/// Header byte 2 of a query: QR=0, opcode QUERY, RD=1 (RFC 1035 §4.1.1).
const FLAGS0_RD: u8 = 0x01;
/// Header byte 3: CD (RFC 4035 §3.2.2).
const FLAGS1_CD: u8 = 0x10;

/// Writes a query for `key` into `out` (cleared first): header with ID 0 (the transport sets
/// a random one), opcode QUERY, RD=1, CD from the key, QDCOUNT=1, ARCOUNT=1; the question with
/// the lowercased name, uncompressed, and the key's QTYPE and QCLASS; then one OPT with our
/// payload size (1232), version 0, DO from the key and no options (SPEC-upstream §4).
///
/// The name comes from [`NameBuf`](crate::NameBuf)'s dotted form, which is lossless because
/// labels never contain `.` (SPEC-dns-wire §2). The root name is a single zero byte.
pub fn write_query(key: &QueryKey, out: &mut Vec<u8>) {
    out.clear();
    let flags1 = if key.checking_disabled { FLAGS1_CD } else { 0 };
    // ID 0, flags, QDCOUNT=1, ANCOUNT=NSCOUNT=0, ARCOUNT=1 (the OPT).
    out.extend_from_slice(&[0, 0, FLAGS0_RD, flags1, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in key.qname.as_str().split('.').filter(|l| !l.is_empty()) {
        // `NameBuf` labels are 1..=63 bytes (RFC 1035 §2.3.4), so this never falls back.
        out.push(u8::try_from(label.len()).unwrap_or(0));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&key.qtype.to_be_bytes());
    out.extend_from_slice(&key.qclass.to_be_bytes());
    write_opt(out, key.dnssec_ok, 0);
}

/// Queries are padded to a multiple of this (RFC 8467 §4.1).
const PADDING_BLOCK: usize = 128;

/// [`write_query`] plus an EDNS Padding option (RFC 7830), so that the message's length on an
/// encrypted connection says little about the name.
pub fn write_padded_query(key: &QueryKey, out: &mut Vec<u8>) {
    write_query(key, out);
    // Code and length of the option take 4 bytes.
    let padding = (PADDING_BLOCK - (out.len() + 4) % PADDING_BLOCK) % PADDING_BLOCK;
    let length = u16::try_from(padding).unwrap_or(0);
    // The OPT comes last and has no options yet, so the last two bytes are its RDLENGTH.
    out.truncate(out.len() - 2);
    out.extend_from_slice(&(length + 4).to_be_bytes());
    out.extend_from_slice(&OPTION_PADDING.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.resize(out.len() + padding, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QueryView;
    use hickory_proto::op::{Message, MessageType, OpCode};
    use hickory_proto::rr::{DNSClass, RecordType};

    fn key(name: &[u8], qtype: u16, cd: bool) -> QueryKey {
        let mut p = vec![
            0,
            1,
            0,
            if cd { FLAGS1_CD } else { 0 },
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        p.extend_from_slice(name);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&[0, 1]);
        QueryView::parse(&p).unwrap().key()
    }

    #[test]
    fn request_query_decodes_with_lowercase_name() {
        let k = key(b"\x03WwW\x07ExAmple\x03COM\x00", 28, false);
        let mut out = vec![0xff; 3];
        write_query(&k, &mut out);
        let m = Message::from_vec(&out).unwrap();
        let h = &m.metadata;
        assert_eq!(h.id, 0);
        assert_eq!(
            (h.message_type, h.op_code),
            (MessageType::Query, OpCode::Query)
        );
        assert!(h.recursion_desired && !h.checking_disabled);
        assert!(!h.authoritative && !h.truncation && !h.recursion_available);
        assert!(!h.authentic_data);
        assert_eq!(m.queries.len(), 1);
        assert_eq!(m.queries[0].name().to_ascii(), "www.example.com.");
        assert_eq!(m.queries[0].query_type(), RecordType::AAAA);
        assert_eq!(m.queries[0].query_class(), DNSClass::IN);
        assert!(m.answers.is_empty() && m.additionals.is_empty());
        // One OPT: our payload size, version 0, DO from the key, no options (M1.17).
        let edns = m.edns.unwrap();
        assert_eq!((edns.max_payload(), edns.version()), (1232, 0));
        assert!(!edns.flags().dnssec_ok && edns.options().as_ref().is_empty());
        // Uncompressed: header + 17 name bytes + type + class + 11-byte OPT.
        assert_eq!(out.len(), 12 + 17 + 4 + 11);
        // Our own parser reads it back to the same key.
        assert_eq!(QueryView::parse(&out).unwrap().key(), k);
    }

    #[test]
    fn request_query_copies_do() {
        let mut p = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, b'a', 0, 0, 1, 0, 1];
        p.extend_from_slice(&[0, 0, 41, 2, 0, 0, 0, 0x80, 0, 0, 0]); // OPT, DO=1
        let k = QueryView::parse(&p).unwrap().key();
        assert!(k.dnssec_ok);
        let mut out = Vec::new();
        write_query(&k, &mut out);
        assert!(
            Message::from_vec(&out)
                .unwrap()
                .edns
                .unwrap()
                .flags()
                .dnssec_ok
        );
        assert_eq!(QueryView::parse(&out).unwrap().key(), k);
    }

    #[test]
    fn request_query_copies_cd() {
        let k = key(b"\x01a\x00", 1, true);
        let mut out = Vec::new();
        write_query(&k, &mut out);
        assert!(Message::from_vec(&out).unwrap().metadata.checking_disabled);
        assert_eq!(QueryView::parse(&out).unwrap().key(), k);
    }

    #[test]
    fn request_query_root_name() {
        let k = key(b"\x00", 2, false);
        let mut out = Vec::new();
        write_query(&k, &mut out);
        assert_eq!(&out[12..17], &[0, 0, 2, 0, 1]);
        assert_eq!(
            Message::from_vec(&out).unwrap().queries[0]
                .name()
                .to_ascii(),
            "."
        );
    }
}
