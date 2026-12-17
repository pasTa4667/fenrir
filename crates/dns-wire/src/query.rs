//! Zero-copy view of an incoming DNS query: the header, its single question
//! (RFC 1035 §§4.1.1–4.1.2) and its EDNS record (RFC 6891).
//!
//! Every later section is walked too, with bounds checks, so a query is accepted only if
//! its declared counts match its bytes exactly. Only the OPT record is decoded.

use crate::edns::Edns;
use crate::header::{HEADER_LEN, Header, ParseError};
use crate::key::QueryKey;
use crate::name::{NameBuf, NameError};
use crate::rr::{Sections, walk};

/// Borrowed view of a query packet with exactly one question. Never allocates.
#[derive(Debug)]
pub struct QueryView<'a> {
    packet: &'a [u8],
    header: Header,
    /// The encoded question as the client sent it: QNAME (original case), QTYPE, QCLASS.
    question: &'a [u8],
    qname: NameBuf,
    qtype: u16,
    qclass: u16,
    question_end: usize,
    edns: Option<Edns>,
    signed: bool,
}

impl<'a> QueryView<'a> {
    /// Parses the header and the one question of `packet`, and walks every record after it.
    ///
    /// Accepting a packet only means it is well-formed: QR, opcode, class, RD and the EDNS
    /// version are for the caller to check before forwarding.
    pub fn parse(packet: &'a [u8]) -> Result<Self, ParseError> {
        let header = Header::parse(packet)?;
        // RFC 9619 §4 forbids more than one question for QUERY. Zero questions is valid DNS
        // in other uses, but a lookup can't be answered without one.
        if header.qdcount != 1 {
            return Err(ParseError::QuestionCount(header.qdcount));
        }
        let q = Question::read(packet)?;
        let mut found = Sections::default();
        walk(packet, &header, q.end, &mut found)?;
        Ok(Self {
            packet,
            header,
            question: packet.get(HEADER_LEN..q.end).ok_or(ParseError::Truncated)?,
            qname: q.qname,
            qtype: q.qtype,
            qclass: q.qclass,
            question_end: q.end,
            edns: found.edns,
            signed: found.signed,
        })
    }

    /// The whole packet this view borrows.
    pub fn packet(&self) -> &'a [u8] {
        self.packet
    }

    /// The decoded header.
    pub fn header(&self) -> Header {
        self.header
    }

    /// The normalized question name.
    pub fn qname(&self) -> &NameBuf {
        &self.qname
    }

    /// Question type.
    pub fn qtype(&self) -> u16 {
        self.qtype
    }

    /// Question class.
    pub fn qclass(&self) -> u16 {
        self.qclass
    }

    /// Offset just past the question, after QTYPE and QCLASS.
    pub fn question_end(&self) -> usize {
        self.question_end
    }

    /// The query's OPT record, if it has one.
    pub fn edns(&self) -> Option<Edns> {
        self.edns
    }

    /// Whether the additional section holds a TSIG or SIG(0) signature (RFC 8945, RFC 2931).
    pub fn is_signed(&self) -> bool {
        self.signed
    }

    /// The encoded question bytes, in the client's original letter case.
    pub(crate) fn question_bytes(&self) -> &'a [u8] {
        self.question
    }

    /// The shared cache/merge key (ADR-008). Copies the inline name; no allocation.
    pub fn key(&self) -> QueryKey {
        QueryKey {
            qname: self.qname.clone(),
            qtype: self.qtype,
            qclass: self.qclass,
            dnssec_ok: self.edns.is_some_and(|e| e.dnssec_ok),
            checking_disabled: self.header.cd,
        }
    }
}

/// The first question of a message, read right after the header.
pub(crate) struct Question {
    pub(crate) qname: NameBuf,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    /// Offset just past QCLASS.
    pub(crate) end: usize,
}

impl Question {
    /// Reads the question at offset 12. Doesn't look at the header or QDCOUNT.
    pub(crate) fn read(packet: &[u8]) -> Result<Self, ParseError> {
        // No name precedes the first question, so a pointer here could only target header
        // bytes. A zero jump budget rejects it before it is followed.
        let (qname, name_end) =
            NameBuf::read_with_jumps(packet, HEADER_LEN, 0).map_err(|e| match e {
                NameError::TooManyPointers => ParseError::CompressedQuestion,
                e => ParseError::Name(e),
            })?;
        let [t0, t1, c0, c1] = *packet
            .get(name_end..)
            .and_then(<[u8]>::first_chunk::<4>)
            .ok_or(ParseError::Truncated)?;
        Ok(Self {
            qname,
            qtype: u16::from_be_bytes([t0, t1]),
            qclass: u16::from_be_bytes([c0, c1]),
            end: name_end + 4,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query: header with `id` and flag bytes, QDCOUNT=`qdcount`, then `question`.
    fn query(id: u16, flags: [u8; 2], qdcount: u16, question: &[u8]) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        p.extend_from_slice(&flags);
        p.extend_from_slice(&qdcount.to_be_bytes());
        p.extend_from_slice(&[0; 6]);
        p.extend_from_slice(question);
        p
    }

    /// Wire name for dotted `name`, then QTYPE and QCLASS.
    fn question(name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut q = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            q.push(u8::try_from(label.len()).unwrap());
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&qclass.to_be_bytes());
        q
    }

    fn simple(id: u16, cd: bool, name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let flags = [0x01, if cd { 0x10 } else { 0 }]; // RD (+ CD)
        query(id, flags, 1, &question(name, qtype, qclass))
    }

    #[test]
    fn query_parses_header_and_question() {
        let p = simple(0x1234, true, "WWW.Example.com", 28, 1);
        let end = p.len();
        let q = QueryView::parse(&p).unwrap();
        assert_eq!(q.header().id, 0x1234);
        assert!(q.header().rd && q.header().cd && !q.header().qr);
        assert_eq!(q.qname().as_str(), "www.example.com");
        assert_eq!((q.qtype(), q.qclass()), (28, 1));
        assert_eq!(q.question_end(), end);
        assert_eq!(q.packet(), &p[..]);
    }

    #[test]
    fn query_root_question() {
        let p = simple(1, false, "", 2, 1);
        let q = QueryView::parse(&p).unwrap();
        assert_eq!((q.qname().as_str(), q.question_end()), ("", 17));
    }

    #[test]
    fn query_shorter_than_header_is_truncated() {
        assert_eq!(
            QueryView::parse(&[0; 11]).unwrap_err(),
            ParseError::Truncated
        );
    }

    #[test]
    fn query_overlong_message_rejected() {
        let mut p = simple(1, false, "a", 1, 1);
        p.resize(65_536, 0);
        assert_eq!(
            QueryView::parse(&p).unwrap_err(),
            ParseError::MessageTooLong
        );
    }

    #[test]
    fn query_question_count_must_be_one() {
        let q = question("a", 1, 1);
        for n in [0, 2, 0xffff] {
            let p = query(1, [0, 0], n, &q);
            assert_eq!(
                QueryView::parse(&p).unwrap_err(),
                ParseError::QuestionCount(n)
            );
        }
    }

    #[test]
    fn query_truncated_question() {
        let full = simple(1, false, "example.com", 1, 1);
        let parse = |cut: usize| QueryView::parse(&full[..cut]).unwrap_err();
        // Inside QCLASS, and right after the name.
        assert_eq!(parse(full.len() - 1), ParseError::Truncated);
        assert_eq!(parse(full.len() - 4), ParseError::Truncated);
        // Inside the name, and with no question bytes at all.
        assert_eq!(parse(15), ParseError::Name(NameError::Truncated));
        assert_eq!(parse(12), ParseError::Name(NameError::Truncated));
    }

    #[test]
    fn query_compressed_question_rejected() {
        // Pointer to offset 0: backward, so plain NameBuf::read would follow it.
        let p = query(1, [0, 0], 1, &[0xc0, 0x00, 0, 1, 0, 1]);
        assert_eq!(
            QueryView::parse(&p).unwrap_err(),
            ParseError::CompressedQuestion
        );
        // A label followed by a pointer is compressed too.
        let p = query(1, [0, 0], 1, &[1, b'a', 0xc0, 0x00, 0, 1, 0, 1]);
        assert_eq!(
            QueryView::parse(&p).unwrap_err(),
            ParseError::CompressedQuestion
        );
    }

    #[test]
    fn query_bad_name_is_name_error() {
        let p = query(1, [0, 0], 1, &[0x40, 0, 0, 1, 0, 1]);
        assert_eq!(
            QueryView::parse(&p).unwrap_err(),
            ParseError::Name(NameError::ReservedLabelType(0x40))
        );
    }

    #[test]
    fn query_key_ignores_id_case_and_rd() {
        let a = simple(1, false, "Example.COM", 1, 1);
        let mut b = simple(2, false, "example.com", 1, 1);
        b[2] = 0; // RD off
        let (ka, kb) = (
            QueryView::parse(&a).unwrap().key(),
            QueryView::parse(&b).unwrap().key(),
        );
        assert_eq!(ka, kb);
        assert_eq!(ka.qname.as_str(), "example.com");
        assert!(!ka.dnssec_ok && !ka.checking_disabled);
    }

    #[test]
    fn query_key_distinguishes_type_class_and_cd() {
        let key = |p: Vec<u8>| QueryView::parse(&p).unwrap().key();
        let base = key(simple(1, false, "example.com", 1, 1));
        assert_ne!(base, key(simple(1, false, "example.com", 28, 1)));
        assert_ne!(base, key(simple(1, false, "example.com", 1, 3)));
        assert_ne!(base, key(simple(1, false, "example.org", 1, 1)));
        let cd = key(simple(1, true, "example.com", 1, 1));
        assert!(cd.checking_disabled);
        assert_ne!(base, cd);
    }
}
