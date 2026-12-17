//! Replies to blocked queries, written straight into the output buffer (SPEC-dns-wire §5a).
//!
//! A sinkhole answers a blocked name itself instead of asking upstream. Depending on the
//! blocking mode (SPEC §1.2) the reply says the name doesn't exist (NXDOMAIN, RFC 1035
//! §4.1.1), that it has no records of the asked type (NODATA: NOERROR with an empty answer,
//! RFC 2308 §2.2), or gives an address that goes nowhere (`0.0.0.0` / `::`). The answer
//! records name the question through a compression pointer (RFC 1035 §4.1.4) to offset 12,
//! where the question's name always starts, so no name is ever copied twice.
//!
//! When the client speaks EDNS, the reply also says *why* with an Extended DNS Error
//! (RFC 8914): INFO-CODE 15 "Blocked", plus an EXTRA-TEXT naming the list that matched.
//!
//! Like Pi-hole FTL, the reply carries no SOA record: without one, a downstream resolver
//! can't cache the negative answer (RFC 2308 §5), so unblocking takes effect at once.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::query::QueryView;

/// QTYPE / TYPE values (RFC 1035 §3.2.2, RFC 3596 §2.1).
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
/// TYPE of the OPT pseudo-record (RFC 6891 §6.1.1).
const TYPE_OPT: u16 = 41;
/// CLASS IN (RFC 1035 §3.2.4).
const CLASS_IN: u16 = 1;
/// A compression pointer to offset 12: the question name, right after the header.
const POINTER_TO_QNAME: [u8; 2] = [0xc0, 0x0c];

/// Header byte 2: QR, AA and RD.
const QR: u8 = 0x80;
const AA: u8 = 0x04;
const RD: u8 = 0x01;
/// Header byte 3: RA and CD.
const RA: u8 = 0x80;
const CD: u8 = 0x10;
/// The opcode's bits in header byte 2.
const OPCODE_MASK: u8 = 0x78;
/// DO is the top bit of the OPT flags (RFC 3225 §3).
const DO_BIT: u8 = 0x80;
/// OPTION-CODE of the Extended DNS Error option (RFC 8914 §2).
const OPTION_EDE: u16 = 15;

/// INFO-CODE 15, "Blocked": the operator's policy blocked the domain (RFC 8914 §4.16).
pub const EDE_BLOCKED: u16 = 15;

/// An Extended DNS Error option (RFC 8914 §2): why the answer is what it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ede {
    /// The INFO-CODE, e.g. [`EDE_BLOCKED`].
    pub info_code: u16,
    /// The EXTRA-TEXT (UTF-8, for humans); `""` sends the code alone.
    pub text: &'static str,
}

/// How a blocked query is answered. Policy picks it (SPEC-policy §4); [`write_blocked`]
/// writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockedAnswer {
    /// RCODE 3: the name doesn't exist. No records.
    NxDomain,
    /// NOERROR with an empty answer: the name exists, but not with this type.
    NoData,
    /// RCODE 5: the server refuses to answer.
    Refused,
    /// NOERROR with an A record for `v4` and/or an AAAA record for `v6`, whichever is
    /// `Some`. With neither, the reply is NODATA.
    Address {
        /// The A record's address, if any.
        v4: Option<Ipv4Addr>,
        /// The AAAA record's address, if any.
        v6: Option<Ipv6Addr>,
    },
}

/// Everything [`write_blocked`] needs besides the query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockedReply {
    /// What to answer.
    pub answer: BlockedAnswer,
    /// TTL of the address records, in seconds (FTL's default is 2).
    pub ttl: u32,
    /// The UDP payload size our OPT advertises, when the query had one.
    pub payload_size: u16,
    /// The Extended DNS Error to add, when the query had an OPT.
    pub ede: Option<Ede>,
}

/// Writes the reply to the blocked query `q` into `out` (cleared first).
///
/// Header: ID, opcode, RD and CD copied; QR=1, RA=1; AA=1 only if address records follow;
/// AD, TC and Z clear. The question is the client's, byte for byte (letter case included).
/// Address records point to the question name and are written only for QCLASS IN. No
/// authority records. If the query had an OPT, the reply gets one (RFC 6891 §7), with
/// `reply.ede` in it. Never more than ~350 bytes with our texts, so it's never truncated.
pub fn write_blocked(q: &QueryView<'_>, reply: &BlockedReply, out: &mut Vec<u8>) {
    out.clear();
    let (rcode, v4, v6) = match reply.answer {
        BlockedAnswer::NxDomain => (3, None, None),
        BlockedAnswer::NoData => (0, None, None),
        BlockedAnswer::Refused => (5, None, None),
        // Address records are IN-class data: another class gets NODATA (SPEC-dns-wire §5a).
        BlockedAnswer::Address { .. } if q.qclass() != CLASS_IN => (0, None, None),
        BlockedAnswer::Address { v4, v6 } => (0, v4, v6),
    };
    let ancount = u16::from(v4.is_some()) + u16::from(v6.is_some());
    let edns = q.edns();
    let header = q.header();
    let flags0 = QR
        | ((header.opcode << 3) & OPCODE_MASK)
        | if ancount > 0 { AA } else { 0 }
        | if header.rd { RD } else { 0 };
    let flags1 = RA | if header.cd { CD } else { 0 } | rcode;
    out.extend_from_slice(&header.id.to_be_bytes());
    out.extend_from_slice(&[flags0, flags1, 0, 1]);
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0, 0]); // NSCOUNT: no SOA
    out.extend_from_slice(&u16::from(edns.is_some()).to_be_bytes());
    out.extend_from_slice(q.question_bytes());
    if let Some(v4) = v4 {
        write_address(out, TYPE_A, reply.ttl, &v4.octets());
    }
    if let Some(v6) = v6 {
        write_address(out, TYPE_AAAA, reply.ttl, &v6.octets());
    }
    if let Some(edns) = edns {
        let flags = if edns.dnssec_ok { DO_BIT } else { 0 };
        out.push(0); // root owner
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&reply.payload_size.to_be_bytes());
        out.extend_from_slice(&[0, 0, flags, 0]); // extended RCODE 0, version 0
        match reply.ede {
            None => out.extend_from_slice(&[0, 0]), // RDLENGTH
            Some(ede) => write_ede(out, &ede),
        }
    }
}

/// Appends the OPT RDATA with one EDE option: RDLENGTH, OPTION-CODE, OPTION-LENGTH,
/// INFO-CODE, EXTRA-TEXT (RFC 8914 §2). A text too long for the lengths is left out.
fn write_ede(out: &mut Vec<u8>, ede: &Ede) {
    let text = ede.text.as_bytes();
    let (Ok(option_len), Ok(rdlen)) =
        (u16::try_from(2 + text.len()), u16::try_from(6 + text.len()))
    else {
        return write_ede(out, &Ede { text: "", ..*ede });
    };
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.extend_from_slice(&OPTION_EDE.to_be_bytes());
    out.extend_from_slice(&option_len.to_be_bytes());
    out.extend_from_slice(&ede.info_code.to_be_bytes());
    out.extend_from_slice(text);
}

/// Appends one address record owned by the question name (RFC 1035 §4.1.3).
fn write_address(out: &mut Vec<u8>, rtype: u16, ttl: u32, rdata: &[u8]) {
    out.extend_from_slice(&POINTER_TO_QNAME);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    // 4 or 16 bytes: always fits.
    out.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(rdata);
}
