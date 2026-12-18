//! The fixed 12-byte message header (RFC 1035 §4.1.1, flags from RFC 2535 §6.1 and RFC 4035 §3.2).
//!
//! ```text
//!  byte 0-1  ID
//!  byte 2    QR | OPCODE(4) | AA | TC | RD
//!  byte 3    RA | Z | AD | CD | RCODE(4)
//!  byte 4-11 QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
//! ```

use crate::name::NameError;

/// Length of the fixed DNS header.
pub(crate) const HEADER_LEN: usize = 12;
/// A DNS message never exceeds 65,535 bytes: TCP frames it with a 16-bit length (RFC 1035 §4.2.2).
pub(crate) const MAX_MESSAGE_LEN: usize = 65_535;

/// Decoded header fields. Values are exposed as sent; deciding what is acceptable is the
/// caller's job. The unassigned Z bit is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Transaction ID, echoed in the reply.
    pub id: u16,
    /// `true` for a response, `false` for a query.
    pub qr: bool,
    /// Kind of query, 0 = QUERY (4 bits).
    pub opcode: u8,
    /// Authoritative answer.
    pub aa: bool,
    /// Truncated: the message didn't fit the transport.
    pub tc: bool,
    /// Recursion desired.
    pub rd: bool,
    /// Recursion available.
    pub ra: bool,
    /// Authentic data (RFC 4035 §3.2.3).
    pub ad: bool,
    /// Checking disabled (RFC 4035 §3.2.2).
    pub cd: bool,
    /// Response code, the low 4 bits (EDNS extends it, RFC 6891 §6.1.3).
    pub rcode: u8,
    /// Number of questions.
    pub qdcount: u16,
    /// Number of answer records.
    pub ancount: u16,
    /// Number of authority records.
    pub nscount: u16,
    /// Number of additional records.
    pub arcount: u16,
}

/// Why a message was rejected.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// A relevant CNAME has conflicting/invalid RDATA or loops/exceeds 16 links.
    #[error("malformed or excessive CNAME chain")]
    MalformedCname,
    /// The message ends before the header, the question or a record is complete.
    #[error("message truncated")]
    Truncated,
    /// The message is longer than 65,535 bytes.
    #[error("message longer than 65535 bytes")]
    MessageTooLong,
    /// A lookup needs exactly one question (RFC 9619 §4); this is how many there were.
    #[error("expected exactly 1 question, got {0}")]
    QuestionCount(u16),
    /// The first question's name uses a compression pointer, but no earlier name exists.
    #[error("compression pointer in the first question")]
    CompressedQuestion,
    /// A name (question or record owner) is malformed.
    #[error(transparent)]
    Name(#[from] NameError),
    /// Bytes remain after the last record the header's counts declare.
    #[error("trailing data after the last record")]
    TrailingData,
    /// An OPT record is in the answer or authority section (RFC 6891 §6.1.1).
    #[error("OPT record outside the additional section")]
    OptOutsideAdditional,
    /// The OPT record's owner isn't the root name as a single zero byte (RFC 6891 §6.1.2).
    #[error("OPT record with a non-root owner")]
    NonRootOpt,
    /// More than one OPT record (RFC 6891 §6.1.1: FORMERR).
    #[error("more than one OPT record")]
    DuplicateOpt,
    /// The OPT's options don't fill its RDATA exactly (RFC 6891 §6.1.2).
    #[error("malformed EDNS option")]
    MalformedOption,
    /// An SOA's RDATA isn't two names followed by exactly 20 bytes (RFC 1035 §3.3.13).
    #[error("malformed SOA record")]
    MalformedSoa,
}

impl Header {
    /// Reads the header from the first 12 bytes of `packet`.
    pub fn parse(packet: &[u8]) -> Result<Self, ParseError> {
        if packet.len() > MAX_MESSAGE_LEN {
            return Err(ParseError::MessageTooLong);
        }
        let [id0, id1, f0, f1, qd0, qd1, an0, an1, ns0, ns1, ar0, ar1] = *packet
            .first_chunk::<HEADER_LEN>()
            .ok_or(ParseError::Truncated)?;
        Ok(Self {
            id: u16::from_be_bytes([id0, id1]),
            qr: f0 & 0x80 != 0,
            opcode: (f0 >> 3) & 0x0f,
            aa: f0 & 0x04 != 0,
            tc: f0 & 0x02 != 0,
            rd: f0 & 0x01 != 0,
            ra: f1 & 0x80 != 0,
            ad: f1 & 0x20 != 0,
            cd: f1 & 0x10 != 0,
            rcode: f1 & 0x0f,
            qdcount: u16::from_be_bytes([qd0, qd1]),
            ancount: u16::from_be_bytes([an0, an1]),
            nscount: u16::from_be_bytes([ns0, ns1]),
            arcount: u16::from_be_bytes([ar0, ar1]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_reads_every_field() {
        let p = [
            0xbe,
            0xef,        // ID
            0b1001_0101, // QR=1, opcode=0010, AA=1, TC=0, RD=1
            0b0110_0011, // RA=0, Z=1 (ignored), AD=1, CD=0, rcode=0011
            0,
            1,
            0,
            2,
            0,
            3,
            0,
            4, // counts
        ];
        let h = Header::parse(&p).unwrap();
        assert_eq!(
            h,
            Header {
                id: 0xbeef,
                qr: true,
                opcode: 2,
                aa: true,
                tc: false,
                rd: true,
                ra: false,
                ad: true,
                cd: false,
                rcode: 3,
                qdcount: 1,
                ancount: 2,
                nscount: 3,
                arcount: 4,
            }
        );
        let mut p = p;
        p[2] = 0b0000_0010; // TC
        p[3] = 0b1001_0000; // RA, CD
        let h = Header::parse(&p).unwrap();
        assert!(!h.qr && h.tc && !h.aa && !h.rd && h.ra && h.cd && !h.ad);
    }

    #[test]
    fn header_too_short_is_truncated() {
        assert_eq!(Header::parse(&[0; 11]), Err(ParseError::Truncated));
    }

    #[test]
    fn header_overlong_message_rejected() {
        assert!(Header::parse(&vec![0; MAX_MESSAGE_LEN]).is_ok());
        assert_eq!(
            Header::parse(&vec![0; MAX_MESSAGE_LEN + 1]),
            Err(ParseError::MessageTooLong)
        );
    }
}
