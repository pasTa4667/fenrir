//! Small reply writers and in-place reply edits (SPEC-dns-wire §5).
//!
//! Error replies echo the client's ID, opcode, RD and CD and its question (RFC 1035 §4.1.1),
//! so the client can match them to its query, plus a minimal OPT if the client sent one
//! (RFC 6891 §7). Upstream replies are passed through as bytes:
//! only the ID is patched and the question's letter case restored for clients that randomize
//! it (RFC 4343 §4.1). Nothing is ever inserted or removed, so compression pointers stay valid.

use crate::edns::{Edns, OPTION_PADDING, write_opt};
use crate::header::{HEADER_LEN, Header, ParseError};
use crate::key::QueryKey;
use crate::query::{QueryView, Question};
use crate::rr::{Sections, walk};

/// Header byte 2: QR.
const QR: u8 = 0x80;
/// Header byte 2: the opcode's four bits.
const OPCODE_MASK: u8 = 0x78;
/// Header byte 2: TC.
const TC: u8 = 0x02;
/// Header byte 2: RD.
const RD: u8 = 0x01;
/// Header byte 3: RA.
const RA: u8 = 0x80;
/// Header byte 3: CD.
const CD: u8 = 0x10;
/// Header bytes 10–11: ARCOUNT.
const ARCOUNT: core::ops::Range<usize> = 10..12;

/// Response codes the writers emit (RFC 1035 §4.1.1, RFC 6891 §6.1.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rcode {
    /// 0: an empty successful answer (NODATA, or a truncated reply), not recursion.
    NoError,
    /// 1: the query was malformed.
    FormErr,
    /// 2: the server couldn't get an answer, e.g. every upstream failed.
    ServFail,
    /// 3: the name doesn't exist.
    NxDomain,
    /// 4: the opcode isn't supported.
    NotImp,
    /// 5: refused by policy, e.g. a client outside the ACL.
    Refused,
    /// 16: unsupported EDNS version. Needs an OPT record to carry the upper bits.
    BadVers,
}

impl Rcode {
    /// The full 12-bit value: the header holds the low 4 bits, OPT the upper 8.
    fn value(self) -> u16 {
        match self {
            Self::NoError => 0,
            Self::FormErr => 1,
            Self::ServFail => 2,
            Self::NxDomain => 3,
            Self::NotImp => 4,
            Self::Refused => 5,
            Self::BadVers => 16,
        }
    }
}

/// Why an error reply couldn't be written.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum WriteError {
    /// The rcode needs an OPT record, but the query had none (RFC 6891 §6.1.3).
    #[error("rcode needs EDNS, but the query has no OPT record")]
    EdnsRequired,
}

/// Writes an error reply to `q` into `out` (cleared first; left empty on error).
///
/// Copies ID, opcode, RD and CD; sets QR and RA (recursion is available through forwarding);
/// clears AA, TC, AD and Z. The question is copied byte for byte. If the query had an OPT,
/// the reply gets a minimal one (our payload size, version 0, DO copied, the RCODE's upper
/// bits; RFC 6891 §7); no other records. [`Rcode::BadVers`] needs that OPT.
pub fn write_error_response(
    q: &QueryView<'_>,
    rcode: Rcode,
    out: &mut Vec<u8>,
) -> Result<(), WriteError> {
    out.clear();
    let value = rcode.value();
    let edns = q.edns();
    if value > 0x0f && edns.is_none() {
        return Err(WriteError::EdnsRequired);
    }
    let [high, low] = value.to_be_bytes();
    // 12 bits: the header takes the low 4, OPT's extended RCODE the upper 8.
    let (header_bits, extended) = (low & 0x0f, (high << 4) | (low >> 4));
    write_header(out, &q.header(), header_bits, 1, u16::from(edns.is_some()));
    out.extend_from_slice(q.question_bytes());
    if let Some(edns) = edns {
        write_opt(out, edns.dnssec_ok, extended);
    }
    Ok(())
}

/// Writes a truncated reply to `q` into `out`: the empty NOERROR reply of
/// [`write_error_response`] with TC=1, so the client retries over TCP (RFC 1035 §4.2.1,
/// RFC 6891 §7: an OPT goes back if the client sent one).
pub fn write_truncated(q: &QueryView<'_>, out: &mut Vec<u8>) {
    // NOERROR needs no OPT, so this can't fail; `out` would just stay empty.
    if write_error_response(q, Rcode::NoError, out).is_ok()
        && let Some(flags0) = out.get_mut(2)
    {
        *flags0 |= TC;
    }
}

/// Removes the OPT record from a reply (for a client that sent none, RFC 6891 §7), together
/// with any additional records after it; ARCOUNT becomes the number before it. Nothing else
/// moves, so compression pointers stay valid (SPEC-dns-wire §5). Validates the whole message
/// first. `Ok(false)` if there is no OPT. On error, the packet is unchanged.
pub fn strip_opt(packet: &mut Vec<u8>) -> Result<bool, ParseError> {
    let Some((at, before)) = find_reply_opt(packet)? else {
        return Ok(false);
    };
    // Validated above: `at` is inside the packet and the header is complete.
    if let Some(arcount) = packet.get_mut(ARCOUNT) {
        arcount.copy_from_slice(&before.to_be_bytes());
    }
    packet.truncate(at);
    Ok(true)
}

/// Sets the UDP payload size of a reply's OPT to `size`, so it advertises our capacity, not
/// the upstream's (RFC 6891 §6.2.3). Validates the whole message first. `Ok(false)` if there
/// is no OPT. On error, the packet is unchanged.
pub fn set_opt_payload(packet: &mut [u8], size: u16) -> Result<bool, ParseError> {
    let Some((at, _)) = find_reply_opt(packet)? else {
        return Ok(false);
    };
    // The OPT owner is one zero byte, then TYPE; CLASS (the payload size) follows.
    match packet.get_mut(at + 3..at + 5) {
        Some(class) => {
            class.copy_from_slice(&size.to_be_bytes());
            Ok(true)
        }
        None => Err(ParseError::Truncated),
    }
}

/// Removes Padding options (RFC 7830) from a reply's OPT, keeping its other options. Only if the
/// OPT is the last record, so no compression pointer can break; `Ok(false)` if nothing was
/// removed. Validates the whole message first. On error, the packet is unchanged.
pub fn strip_padding(packet: &mut Vec<u8>) -> Result<bool, ParseError> {
    let Some((at, _)) = find_reply_opt(packet)? else {
        return Ok(false);
    };
    // Root owner, TYPE, CLASS and TTL, then RDLENGTH and the options.
    let (length_at, start) = (at + 9, at + 11);
    let length = packet.get(length_at..).and_then(<[u8]>::first_chunk::<2>);
    let length = usize::from(u16::from_be_bytes(*length.ok_or(ParseError::Truncated)?));
    if start + length != packet.len() {
        return Ok(false);
    }
    let options = packet.split_off(start);
    let mut rest = options.as_slice();
    // The walk has checked that every option is complete.
    while let Some([c0, c1, l0, l1]) = rest.first_chunk::<4>() {
        let end = 4 + usize::from(u16::from_be_bytes([*l0, *l1]));
        let (option, next) = rest.split_at_checked(end).unwrap_or((rest, &[]));
        if u16::from_be_bytes([*c0, *c1]) != OPTION_PADDING {
            packet.extend_from_slice(option);
        }
        rest = next;
    }
    let kept = packet.len() - start;
    if let Some(field) = packet.get_mut(length_at..start) {
        // Not more than before, so it fits.
        field.copy_from_slice(&u16::try_from(kept).unwrap_or(0).to_be_bytes());
    }
    Ok(kept != length)
}

/// Validates a whole reply (header, at most one question, every record envelope, OPT rules)
/// and returns where its OPT starts and how many additional records precede it.
fn find_reply_opt(packet: &[u8]) -> Result<Option<(usize, u16)>, ParseError> {
    let header = Header::parse(packet)?;
    let start = match header.qdcount {
        0 => HEADER_LEN,
        1 => Question::read(packet)?.end,
        n => return Err(ParseError::QuestionCount(n)),
    };
    let mut found = Sections::default();
    walk(packet, &header, start, &mut found)?;
    Ok(found.opt_at)
}

/// Writes a FORMERR reply for a packet that may not parse, into `out` (cleared first).
///
/// Returns `false`, with `out` empty, when the packet should be dropped silently: shorter than
/// a header, longer than 65,535 bytes, or a response (QR=1; answering it could start a
/// reflection loop). Otherwise echoes what was validated: the header's ID/opcode/RD/CD, and
/// the question if exactly one well-formed uncompressed question is present (else QDCOUNT=0).
/// If walking the records found an OPT before the walk failed, a minimal OPT is added (RFC
/// 6891 §7); its presence is never guessed from raw bytes.
pub fn write_formerr(packet: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    let Ok(header) = Header::parse(packet) else {
        return false;
    };
    if header.qr {
        return false;
    }
    let (question, edns) = match header.qdcount {
        0 => (None, find_opt(packet, &header, HEADER_LEN)),
        1 => match Question::read(packet) {
            Ok(q) => (
                packet.get(HEADER_LEN..q.end),
                find_opt(packet, &header, q.end),
            ),
            Err(_) => (None, None),
        },
        _ => (None, None),
    };
    let arcount = u16::from(edns.is_some());
    write_header(out, &header, 1, u16::from(question.is_some()), arcount);
    out.extend_from_slice(question.unwrap_or_default());
    if let Some(edns) = edns {
        write_opt(out, edns.dnssec_ok, 0);
    }
    true
}

/// The first OPT the record walk from `start` identifies, even if the walk then fails.
fn find_opt(packet: &[u8], header: &Header, start: usize) -> Option<Edns> {
    let mut found = Sections::default();
    let _ = walk(packet, header, start, &mut found);
    found.edns
}

/// Sets the message ID (bytes 0–1). Returns `false`, changing nothing, if `packet` is
/// shorter than a header.
pub fn patch_id(packet: &mut [u8], id: u16) -> bool {
    if packet.len() < HEADER_LEN {
        return false;
    }
    match packet.first_chunk_mut::<2>() {
        Some(bytes) => {
            *bytes = id.to_be_bytes();
            true
        }
        None => false,
    }
}

/// Copies the client's question name (with its letter case) over the reply's question name.
///
/// The reply must be a response (QR=1) with one uncompressed question equal to `q`'s,
/// ignoring case. The name's length doesn't change, so no other byte moves and compression
/// pointers into the question stay valid. Returns `false`, changing nothing, otherwise.
pub fn restore_question_case(reply: &mut [u8], q: &QueryView<'_>) -> bool {
    let Some(reply_q) = response_question(reply) else {
        return false;
    };
    if reply_q.qname != *q.qname() || reply_q.qtype != q.qtype() || reply_q.qclass != q.qclass() {
        return false;
    }
    // Same normalized name, both uncompressed → same labels → same encoded length.
    let Some((client_name, _)) = q.question_bytes().split_last_chunk::<4>() else {
        return false;
    };
    match reply.get_mut(HEADER_LEN..reply_q.end - 4) {
        Some(dest) if dest.len() == client_name.len() => {
            dest.copy_from_slice(client_name);
            true
        }
        _ => false,
    }
}

/// Is `reply` a response to the query `id` + `key`? Checks QR=1, opcode QUERY, the ID, and
/// one complete question matching `key`'s name (ignoring case), type and class.
///
/// Doesn't check the source address (the transport does, RFC 5452 §9.1), the DO/CD flags or
/// anything after the question. A short TC=1 reply can match.
pub fn response_matches(reply: &[u8], id: u16, key: &QueryKey) -> bool {
    match (Header::parse(reply), response_question(reply)) {
        (Ok(h), Some(q)) => {
            h.opcode == 0
                && h.id == id
                && q.qname == key.qname
                && q.qtype == key.qtype
                && q.qclass == key.qclass
        }
        _ => false,
    }
}

/// The question of a response (QR=1) with exactly one question.
fn response_question(reply: &[u8]) -> Option<Question> {
    let h = Header::parse(reply).ok()?;
    if !h.qr || h.qdcount != 1 {
        return None;
    }
    Question::read(reply).ok()
}

/// Appends a reply header: QR=1, RA=1, ID/opcode/RD/CD from `query`, the given rcode,
/// QDCOUNT and ARCOUNT, other counts and flags zero.
fn write_header(out: &mut Vec<u8>, query: &Header, rcode: u8, qdcount: u16, arcount: u16) {
    let flags0 = QR | ((query.opcode << 3) & OPCODE_MASK) | if query.rd { RD } else { 0 };
    let flags1 = RA | if query.cd { CD } else { 0 } | (rcode & 0x0f);
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&[flags0, flags1]);
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&arcount.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

    /// A query for `name`/`qtype` with every header flag we must not copy set (AA, TC, AD, Z).
    fn query(id: u16, name: &str, qtype: u16, rd: bool, cd: bool) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        p.push(0b0000_0110 | u8::from(rd)); // opcode 0, AA, TC, RD?
        p.push(0b0110_0000 | if cd { CD } else { 0 }); // Z, AD, CD?
        p.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.').filter(|l| !l.is_empty()) {
            p.push(u8::try_from(label.len()).unwrap());
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&[0, 1]); // IN
        p
    }

    /// An upstream-style reply for `name` A, with an answer whose owner is a pointer to the
    /// question name (hickory compresses it).
    fn reply(id: u16, name: &str) -> Vec<u8> {
        let name = Name::from_ascii(name).unwrap();
        let mut m = Message::response(id, OpCode::Query);
        m.add_query(Query::query(name.clone(), RecordType::A));
        m.add_answer(Record::from_rdata(
            name,
            300,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        m.to_vec().unwrap()
    }

    #[test]
    fn response_error_reply_echoes_query() {
        let p = query(0xabcd, "ExAmple.COM", 28, true, true);
        let q = QueryView::parse(&p).unwrap();
        let cases = [
            (Rcode::NoError, ResponseCode::NoError),
            (Rcode::FormErr, ResponseCode::FormErr),
            (Rcode::ServFail, ResponseCode::ServFail),
            (Rcode::NxDomain, ResponseCode::NXDomain),
            (Rcode::NotImp, ResponseCode::NotImp),
            (Rcode::Refused, ResponseCode::Refused),
        ];
        let mut out = vec![0xff; 40]; // stale content must be cleared
        for (rcode, expected) in cases {
            write_error_response(&q, rcode, &mut out).unwrap();
            assert_eq!(out.len(), p.len());
            let m = Message::from_vec(&out).unwrap();
            let h = &m.metadata;
            assert_eq!(h.id, 0xabcd);
            assert_eq!(h.message_type, MessageType::Response);
            assert_eq!(h.op_code, OpCode::Query);
            assert_eq!(h.response_code, expected);
            assert!(h.recursion_desired && h.recursion_available && h.checking_disabled);
            assert!(!h.authoritative && !h.truncation && !h.authentic_data);
            assert_eq!(out[3] & 0x40, 0, "Z must be cleared");
            assert_eq!(m.queries.len(), 1);
            // The question keeps the client's case.
            assert_eq!(m.queries[0].name().to_ascii(), "ExAmple.COM.");
            assert_eq!(m.queries[0].query_type(), RecordType::AAAA);
            assert_eq!(m.queries[0].query_class(), DNSClass::IN);
            assert!(m.answers.is_empty() && m.authorities.is_empty());
            assert!(m.additionals.is_empty() && m.edns.is_none());
        }
    }

    #[test]
    fn response_error_reply_copies_opcode_and_clear_flags() {
        let mut p = query(7, "a", 1, false, false);
        p[2] = 2 << 3; // opcode STATUS, nothing else
        p[3] = 0;
        let mut out = Vec::new();
        write_error_response(&QueryView::parse(&p).unwrap(), Rcode::NotImp, &mut out).unwrap();
        let h = Message::from_vec(&out).unwrap().metadata;
        assert_eq!(h.op_code, OpCode::Status);
        assert!(!h.recursion_desired && !h.checking_disabled && h.recursion_available);
    }

    #[test]
    fn response_error_reply_drops_other_records() {
        let mut p = query(1, "a", 1, true, false);
        let len = p.len();
        // One additional A record owned by the question name (pointer to offset 12).
        p[11] = 1;
        p.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        let mut out = Vec::new();
        write_error_response(&QueryView::parse(&p).unwrap(), Rcode::ServFail, &mut out).unwrap();
        assert_eq!(out.len(), len);
        assert_eq!(&out[6..12], &[0; 6]);
    }

    /// `query(..)` plus OPT records with the given TTL bytes (ext. RCODE, version, flags).
    fn with_opts(mut p: Vec<u8>, ttls: &[[u8; 4]]) -> Vec<u8> {
        p[11] = u8::try_from(ttls.len()).unwrap();
        for ttl in ttls {
            p.extend_from_slice(&[0, 0, 41, 0x10, 0x00]); // root, OPT, payload 4096
            p.extend_from_slice(ttl);
            p.extend_from_slice(&[0, 0]);
        }
        p
    }

    #[test]
    fn response_error_reply_echoes_opt() {
        for (flags, dnssec_ok) in [(0x80, true), (0, false)] {
            let p = with_opts(query(5, "a", 1, true, false), &[[0, 0, flags, 0]]);
            let q = QueryView::parse(&p).unwrap();
            let mut out = Vec::new();
            write_error_response(&q, Rcode::ServFail, &mut out).unwrap();
            assert_eq!(out.len(), q.question_end() + 11);
            let m = Message::from_vec(&out).unwrap();
            assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
            let edns = m.edns.unwrap();
            assert_eq!(edns.max_payload(), 1232);
            assert_eq!(edns.flags().dnssec_ok, dnssec_ok);
            assert_eq!((edns.version(), edns.options().as_ref().len()), (0, 0));
            assert!(m.additionals.is_empty());
        }
    }

    #[test]
    fn response_badvers_with_edns() {
        let p = with_opts(query(5, "a", 1, true, false), &[[0, 1, 0, 0]]);
        let q = QueryView::parse(&p).unwrap();
        let mut out = Vec::new();
        write_error_response(&q, Rcode::BadVers, &mut out).unwrap();
        assert_eq!(out[3] & 0x0f, 0, "header holds the low 4 bits of 16");
        let m = Message::from_vec(&out).unwrap();
        // BADVERS and BADSIG share the value 16; hickory names it BADSIG.
        assert_eq!(u16::from(m.metadata.response_code), 16);
        assert_eq!(m.edns.unwrap().version(), 0);
    }

    #[test]
    fn response_formerr_echoes_an_identified_opt() {
        let base = query(9, "a", 1, true, false);
        let duplicate = with_opts(base.clone(), &[[0, 0, 0x80, 0], [0, 0, 0, 0]]);
        let mut malformed = with_opts(base.clone(), &[[0, 0, 0, 0]]);
        let n = malformed.len();
        malformed[n - 1] = 3; // RDLENGTH 3: one incomplete option
        malformed.extend_from_slice(&[0, 10, 0]);
        let mut no_question = with_opts(base.clone(), &[[0, 0, 0, 0]]);
        no_question[5] = 0; // QDCOUNT 0: the OPT follows the header
        no_question.drain(12..base.len());
        for (p, dnssec_ok) in [(duplicate, true), (malformed, false), (no_question, false)] {
            assert!(QueryView::parse(&p).is_err());
            let mut out = Vec::new();
            assert!(write_formerr(&p, &mut out));
            let m = Message::from_vec(&out).unwrap();
            assert_eq!(m.metadata.response_code, ResponseCode::FormErr);
            let edns = m.edns.expect("OPT echoed");
            assert_eq!(
                (edns.flags().dnssec_ok, edns.max_payload()),
                (dnssec_ok, 1232)
            );
        }
        // Cut inside the OPT: it was never identified, so no OPT.
        let p = with_opts(base, &[[0, 0, 0, 0]]);
        let mut out = Vec::new();
        assert!(write_formerr(&p[..p.len() - 3], &mut out));
        assert!(Message::from_vec(&out).unwrap().edns.is_none());
    }

    #[test]
    fn response_truncated_reply() {
        for edns in [false, true] {
            let mut p = query(0x77, "Big.Example", 16, true, true);
            if edns {
                p = with_opts(p, &[[0, 0, 0x80, 0]]);
            }
            let q = QueryView::parse(&p).unwrap();
            let mut out = vec![1, 2, 3];
            write_truncated(&q, &mut out);
            let m = Message::from_vec(&out).unwrap();
            let h = &m.metadata;
            assert_eq!((h.id, h.response_code), (0x77, ResponseCode::NoError));
            assert!(h.truncation && h.recursion_desired && h.checking_disabled);
            assert_eq!(m.queries[0].name().to_ascii(), "Big.Example.");
            assert!(m.answers.is_empty() && m.authorities.is_empty());
            assert_eq!(m.edns.is_some(), edns);
            assert_eq!(out.len(), q.question_end() + if edns { 11 } else { 0 });
        }
    }

    /// A reply to `example.com.` A with an answer, then additional records: an A record
    /// before the OPT if `before`, the OPT (DO=1, payload 4096), an A record after it if
    /// `after`. Every owner is a pointer to the question name.
    fn reply_with_opt(before: bool, after: bool) -> Vec<u8> {
        let mut r = reply(0x42, "example.com.");
        let a = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9];
        let mut arcount = 1;
        if before {
            r.extend_from_slice(&a);
            arcount += 1;
        }
        r.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        if after {
            r.extend_from_slice(&a);
            arcount += 1;
        }
        r[11] = arcount;
        r
    }

    #[test]
    fn response_strip_opt_removes_it_and_what_follows() {
        for (before, after) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut r = reply_with_opt(before, after);
            let original = r.clone();
            assert_eq!(strip_opt(&mut r), Ok(true));
            let opt_at = original.len() - 11 - if after { 16 } else { 0 };
            assert_eq!(r.len(), opt_at, "truncated at the OPT");
            assert_eq!(
                &r[12..opt_at],
                &original[12..opt_at],
                "nothing before it moved"
            );
            let m = Message::from_vec(&r).unwrap();
            assert!(m.edns.is_none());
            assert_eq!(m.additionals.len(), usize::from(before));
            // Compressed owners still decode.
            assert_eq!(m.answers[0].name.to_ascii(), "example.com.");
        }
    }

    #[test]
    fn response_strip_opt_absent_and_malformed() {
        let mut r = reply(1, "example.com.");
        let original = r.clone();
        assert_eq!(strip_opt(&mut r), Ok(false));
        assert_eq!(r, original);
        let mut duplicate = reply_with_opt(false, false);
        duplicate[11] = 2;
        duplicate.extend_from_slice(&[0, 0, 41, 2, 0, 0, 0, 0, 0, 0, 0]);
        let mut trailing = reply_with_opt(false, false);
        trailing.push(0);
        let mut short = reply_with_opt(false, false);
        short.pop();
        let cases = [
            (duplicate, ParseError::DuplicateOpt),
            (trailing, ParseError::TrailingData),
            (short, ParseError::Truncated),
            (vec![0; 11], ParseError::Truncated),
        ];
        for (mut r, error) in cases {
            let original = r.clone();
            let stripped = strip_opt(&mut r);
            assert_eq!(r, original, "unchanged on error");
            assert_eq!(set_opt_payload(&mut r, 1232), stripped);
            assert_eq!(r, original);
            assert_eq!(stripped, Err(error));
        }
    }

    #[test]
    fn response_set_opt_payload() {
        let mut r = reply_with_opt(true, true);
        let original = r.clone();
        assert_eq!(set_opt_payload(&mut r, 1232), Ok(true));
        assert_eq!(r.len(), original.len());
        let m = Message::from_vec(&r).unwrap();
        let edns = m.edns.unwrap();
        assert_eq!((edns.max_payload(), edns.flags().dnssec_ok), (1232, true));
        assert_eq!(m.additionals.len(), 2);
        let changed: Vec<usize> = (0..r.len()).filter(|&i| r[i] != original[i]).collect();
        assert_eq!(changed.len(), 2, "only the CLASS bytes");
        let mut plain = reply(1, "example.com.");
        let before = plain.clone();
        assert_eq!(set_opt_payload(&mut plain, 1232), Ok(false));
        assert_eq!(plain, before);
    }

    #[test]
    fn response_badvers_needs_edns() {
        let p = query(1, "a", 1, true, false);
        let mut out = vec![1, 2, 3];
        let q = QueryView::parse(&p).unwrap();
        assert_eq!(
            write_error_response(&q, Rcode::BadVers, &mut out),
            Err(WriteError::EdnsRequired)
        );
        assert!(out.is_empty());
    }

    #[test]
    fn response_formerr_keeps_valid_question() {
        let p = query(9, "Example.com", 1, true, true);
        let mut out = vec![0xff];
        assert!(write_formerr(&p, &mut out));
        let m = Message::from_vec(&out).unwrap();
        assert_eq!(m.metadata.response_code, ResponseCode::FormErr);
        assert_eq!(m.metadata.id, 9);
        assert!(m.metadata.recursion_desired && m.metadata.checking_disabled);
        assert!(m.metadata.recursion_available && !m.metadata.authoritative);
        assert_eq!(m.queries[0].name().to_ascii(), "Example.com.");
    }

    #[test]
    fn response_formerr_header_only_without_valid_question() {
        let good = query(9, "example.com", 1, true, false);
        let mut two = good.clone();
        two[5] = 2;
        let mut compressed = good[..12].to_vec();
        compressed.extend_from_slice(&[0xc0, 0, 0, 1, 0, 1]);
        let truncated = &good[..good.len() - 2];
        for p in [&two[..], &compressed, truncated, &good[..12]] {
            let mut out = Vec::new();
            assert!(write_formerr(p, &mut out));
            assert_eq!(out.len(), 12);
            let m = Message::from_vec(&out).unwrap();
            assert_eq!(m.metadata.response_code, ResponseCode::FormErr);
            assert!(m.queries.is_empty());
        }
    }

    #[test]
    fn response_formerr_drops_short_long_and_responses() {
        let mut out = vec![1];
        assert!(!write_formerr(&[0; 11], &mut out));
        assert!(out.is_empty());
        let mut long = query(1, "a", 1, false, false);
        long.resize(65_536, 0);
        assert!(!write_formerr(&long, &mut out));
        assert!(!write_formerr(&reply(1, "a."), &mut out));
        assert!(out.is_empty());
    }

    #[test]
    fn response_patch_id() {
        let mut r = reply(1, "example.com.");
        let before = r.clone();
        assert!(patch_id(&mut r, 0xbeef));
        assert_eq!(&r[..2], &[0xbe, 0xef]);
        assert_eq!(&r[2..], &before[2..]);
        let mut short = [0_u8; 11];
        assert!(!patch_id(&mut short, 0xbeef));
        assert_eq!(short, [0; 11]);
    }

    #[test]
    fn response_restore_question_case() {
        let p = query(1, "ExAmPle.CoM", 1, true, false);
        let q = QueryView::parse(&p).unwrap();
        let mut r = reply(1, "example.com.");
        let before = r.clone();
        assert!(restore_question_case(&mut r, &q));
        assert_eq!(r.len(), before.len());
        // Only the question name changed; the answer (with its pointer) is untouched.
        let name_end = 12 + 13;
        assert_eq!(&r[12..name_end], &p[12..name_end]);
        assert_eq!(&r[name_end..], &before[name_end..]);
        let m = Message::from_vec(&r).unwrap();
        assert_eq!(m.queries[0].name().to_ascii(), "ExAmPle.CoM.");
        assert_eq!(m.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
    }

    #[test]
    fn response_restore_question_case_refuses_mismatch() {
        let q_bytes = query(1, "example.com", 1, true, false);
        let q = QueryView::parse(&q_bytes).unwrap();
        let other_name = reply(1, "example.org.");
        let mut other_type = reply(1, "example.com.");
        other_type[12 + 13 + 1] = 28;
        let mut not_response = reply(1, "example.com.");
        not_response[2] &= !QR;
        let mut compressed = reply(1, "example.com.")[..12].to_vec();
        compressed.extend_from_slice(&[0xc0, 0, 0, 1, 0, 1]);
        for r in [
            other_name,
            other_type,
            not_response,
            compressed,
            vec![0; 11],
        ] {
            let mut r2 = r.clone();
            assert!(!restore_question_case(&mut r2, &q));
            assert_eq!(r2, r);
        }
    }

    #[test]
    fn response_matches_checks_id_question_qr_opcode() {
        let q_bytes = query(1, "Example.com", 1, true, false);
        let key = QueryView::parse(&q_bytes).unwrap().key();
        let r = reply(42, "example.COM.");
        assert!(response_matches(&r, 42, &key));
        assert!(!response_matches(&r, 43, &key));
        assert!(!response_matches(&reply(42, "example.org."), 42, &key));
        let mut other_type = r.clone();
        other_type[12 + 13 + 1] = 28;
        assert!(!response_matches(&other_type, 42, &key));
        let mut other_class = r.clone();
        other_class[12 + 13 + 3] = 3;
        assert!(!response_matches(&other_class, 42, &key));
        let mut not_response = r.clone();
        not_response[2] &= !QR;
        assert!(!response_matches(&not_response, 42, &key));
        let mut notify = r.clone();
        notify[2] |= 4 << 3;
        assert!(!response_matches(&notify, 42, &key));
        assert!(!response_matches(&r[..12], 42, &key));
        assert!(!response_matches(&r[..20], 42, &key));
        // A truncated (TC=1) reply with just header + question still matches.
        let mut tc = r[..12 + 13 + 4].to_vec();
        tc[2] |= 0x02;
        tc[7] = 0; // ANCOUNT 0
        assert!(response_matches(&tc, 42, &key));
    }
}
