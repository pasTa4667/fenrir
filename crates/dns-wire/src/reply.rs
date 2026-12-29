//! What a cache needs from an upstream reply (SPEC-dns-wire §5c, ADR-003).
//!
//! Every resource record carries a TTL: how many seconds it may be cached (RFC 1035 §3.2.1).
//! A cache that keeps the reply's bytes must lower those TTLs as the entry ages, so it needs
//! the offset of each TTL field. A negative answer (NXDOMAIN or NODATA) has no records of its
//! own; it may be cached for the SOA's negative TTL instead (RFC 2308 §5), which needs the
//! SOA's MINIMUM field.

use std::net::IpAddr;

use crate::edns::Edns;
use crate::header::{HEADER_LEN, Header, ParseError};
use crate::name::skip_name;
use crate::query::Question;
use crate::rr::{Record, Section, Sections, TYPE_OPT, walk_with};

/// SOA, start of a zone of authority (RFC 1035 §3.3.13).
const TYPE_SOA: u16 = 6;
/// SERIAL, REFRESH, RETRY, EXPIRE and MINIMUM after the SOA's two names.
const SOA_FIXED_LEN: usize = 20;

/// What [`walk_reply`] found besides the TTL offsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyInfo {
    /// The reply's header.
    pub header: Header,
    /// The reply's OPT, if any (its extended RCODE matters to a cache).
    pub edns: Option<Edns>,
    /// The smallest TTL of any record except OPT; `None` if there are none. A TTL with the
    /// top bit set counts as 0 (RFC 2181 §8).
    pub min_ttl: Option<u32>,
    /// The MINIMUM field of the first SOA in the authority section (RFC 2308 §4), same
    /// top-bit rule.
    pub soa_minimum: Option<u32>,
}

/// Walks a whole reply (header, at most one question, every record envelope, the OPT
/// rules) and puts the offset of each record's TTL field, except OPT's, into `ttl_offsets`
/// (cleared first). Doesn't look at QR or the RCODE: what is cacheable is the cache's rule.
pub fn walk_reply(reply: &[u8], ttl_offsets: &mut Vec<u16>) -> Result<ReplyInfo, ParseError> {
    ttl_offsets.clear();
    let header = Header::parse(reply)?;
    let start = match header.qdcount {
        0 => HEADER_LEN,
        1 => Question::read(reply)?.end,
        n => return Err(ParseError::QuestionCount(n)),
    };
    let mut found = Sections::default();
    let mut min_ttl: Option<u32> = None;
    let mut soa_minimum = None;
    walk_with(reply, &header, start, &mut found, |r: &Record| {
        if r.rtype == TYPE_OPT {
            return Ok(());
        }
        // `Header::parse` bounds the message to 65,535 bytes, so this never fails.
        let at = u16::try_from(r.ttl_at).map_err(|_| ParseError::MessageTooLong)?;
        ttl_offsets.push(at);
        let ttl = ttl_value(r.ttl);
        min_ttl = Some(min_ttl.map_or(ttl, |m| m.min(ttl)));
        if r.section == Section::Authority && r.rtype == TYPE_SOA && soa_minimum.is_none() {
            soa_minimum = Some(ttl_value(soa_min(reply, r)?));
        }
        Ok(())
    })?;
    Ok(ReplyInfo {
        header,
        edns: found.edns,
        min_ttl,
        soa_minimum,
    })
}

/// Lowers every TTL except OPT's by `seconds`, not below 0: an HTTP cache has kept this reply for
/// that long already (RFC 8484 §5.1).
pub fn age_ttls(reply: &mut [u8], seconds: u32) -> Result<(), ParseError> {
    let mut offsets = Vec::new();
    walk_reply(reply, &mut offsets)?;
    for at in offsets {
        let field = reply.get_mut(usize::from(at)..);
        if let Some(field) = field.and_then(<[u8]>::first_chunk_mut::<4>) {
            let ttl = ttl_value(u32::from_be_bytes(*field));
            *field = ttl.saturating_sub(seconds).to_be_bytes();
        }
    }
    Ok(())
}

/// The A and AAAA records of the answer section, whatever their owner: the resolver that sent
/// this has already followed the CNAMEs. For Fenrir's own lookups.
pub fn addresses(reply: &[u8]) -> Result<Vec<IpAddr>, ParseError> {
    let header = Header::parse(reply)?;
    let start = match header.qdcount {
        0 => HEADER_LEN,
        _ => Question::read(reply)?.end,
    };
    let mut found = Vec::new();
    walk_with(reply, &header, start, &mut Sections::default(), |r| {
        let rdata = reply.get(r.rdata_start..r.end).unwrap_or_default();
        let v4 = <[u8; 4]>::try_from(rdata).map(IpAddr::from);
        let v6 = <[u8; 16]>::try_from(rdata).map(IpAddr::from);
        match (r.section, r.rtype) {
            (Section::Answer, 1) => found.extend(v4),
            (Section::Answer, 28) => found.extend(v6),
            _ => {}
        }
        Ok(())
    })?;
    Ok(found)
}

/// A TTL as a cache must read it: values with the top bit set mean 0 (RFC 2181 §8).
pub(crate) fn ttl_value(raw: u32) -> u32 {
    if raw > i32::MAX as u32 { 0 } else { raw }
}

/// The MINIMUM field of an SOA record: after MNAME and RNAME, which must both end inside
/// the RDATA, exactly 20 bytes must remain, and MINIMUM is the last 4.
fn soa_min(reply: &[u8], r: &Record) -> Result<u32, ParseError> {
    let mname_end = skip_name(reply, r.rdata_start)?;
    if mname_end > r.end {
        return Err(ParseError::MalformedSoa);
    }
    let rname_end = skip_name(reply, mname_end)?;
    if rname_end + SOA_FIXED_LEN != r.end {
        return Err(ParseError::MalformedSoa);
    }
    reply
        .get(r.end - 4..r.end)
        .and_then(|b| b.first_chunk::<4>())
        .map(|b| u32::from_be_bytes(*b))
        .ok_or(ParseError::MalformedSoa)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Edns as HEdns, Message, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, CNAME, SOA};
    use hickory_proto::rr::{Name, RData, Record as HRecord, RecordType};

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn soa(ttl: u32, minimum: u32) -> HRecord {
        let rdata = SOA::new(
            name("ns.example.com."),
            name("hostmaster.example.com."),
            1,
            7200,
            900,
            1_209_600,
            minimum,
        );
        HRecord::from_rdata(name("example.com."), ttl, RData::SOA(rdata))
    }

    /// `www.example.com` A: a CNAME (100) and an A (300) answer, an SOA (900, MINIMUM 60) in
    /// authority, an A (50) and an OPT in additional. hickory compresses every name.
    fn full_reply() -> Vec<u8> {
        let mut m = Message::response(7, OpCode::Query);
        m.add_query(Query::query(name("www.example.com."), RecordType::A));
        m.add_answer(HRecord::from_rdata(
            name("www.example.com."),
            100,
            RData::CNAME(CNAME(name("web.example.com."))),
        ));
        m.add_answer(HRecord::from_rdata(
            name("web.example.com."),
            300,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        m.add_authority(soa(900, 60));
        m.add_additional(HRecord::from_rdata(
            name("ns.example.com."),
            50,
            RData::A(A::new(192, 0, 2, 53)),
        ));
        m.set_edns(HEdns::new());
        m.to_vec().unwrap()
    }

    fn ttls(m: &Message) -> Vec<u32> {
        let records = m.answers.iter().chain(&m.authorities).chain(&m.additionals);
        records.map(|r| r.ttl).collect()
    }

    #[test]
    fn reply_offsets_point_at_every_ttl_except_opt() {
        let p = full_reply();
        let mut offsets = vec![9; 3]; // stale content must be cleared
        let info = walk_reply(&p, &mut offsets).unwrap();
        assert_eq!(offsets.len(), 4);
        assert!(info.edns.is_some());
        let read = |at: u16| {
            let at = usize::from(at);
            u32::from_be_bytes(p[at..at + 4].try_into().unwrap())
        };
        let raw: Vec<u32> = offsets.iter().map(|&o| read(o)).collect();
        assert_eq!(raw, [100, 300, 900, 50]);
        // Writing through the offsets changes exactly those TTLs, as hickory decodes them.
        let mut patched = p.clone();
        for (i, &o) in offsets.iter().enumerate() {
            let o = usize::from(o);
            patched[o..o + 4].copy_from_slice(&(1000 + u32::try_from(i).unwrap()).to_be_bytes());
        }
        let m = Message::from_vec(&patched).unwrap();
        assert_eq!(ttls(&m), [1000, 1001, 1002, 1003]);
        assert!(m.edns.is_some(), "the OPT is untouched");
    }

    #[test]
    fn reply_min_ttl_and_soa_minimum() {
        let info = walk_reply(&full_reply(), &mut Vec::new()).unwrap();
        assert_eq!(info.min_ttl, Some(50));
        assert_eq!(info.soa_minimum, Some(60));
        assert_eq!(info.header.ancount, 2);
    }

    #[test]
    fn reply_negative_answer() {
        let mut m = Message::response(1, OpCode::Query);
        m.metadata.response_code = ResponseCode::NXDomain;
        m.add_query(Query::query(name("nope.example.com."), RecordType::A));
        m.add_authority(soa(3600, 300));
        m.add_authority(soa(10, 5)); // only the first SOA counts
        let info = walk_reply(&m.to_vec().unwrap(), &mut Vec::new()).unwrap();
        assert_eq!(info.header.rcode, 3);
        assert_eq!((info.min_ttl, info.soa_minimum), (Some(10), Some(300)));
    }

    #[test]
    fn reply_without_records() {
        let mut m = Message::response(1, OpCode::Query);
        m.add_query(Query::query(name("a."), RecordType::A));
        m.set_edns(HEdns::new());
        let mut offsets = vec![1];
        let info = walk_reply(&m.to_vec().unwrap(), &mut offsets).unwrap();
        assert!(offsets.is_empty());
        assert_eq!((info.min_ttl, info.soa_minimum), (None, None));
        // No question at all is fine too (QDCOUNT 0).
        let header_only = [0, 1, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(walk_reply(&header_only, &mut offsets).is_ok());
    }

    #[test]
    fn reply_soa_outside_authority_is_not_a_negative_ttl() {
        let mut m = Message::response(1, OpCode::Query);
        m.add_query(Query::query(name("example.com."), RecordType::SOA));
        m.add_answer(soa(900, 60));
        let info = walk_reply(&m.to_vec().unwrap(), &mut Vec::new()).unwrap();
        assert_eq!((info.min_ttl, info.soa_minimum), (Some(900), None));
    }

    #[test]
    fn reply_top_bit_ttls_count_as_zero() {
        let mut p = full_reply();
        let mut offsets = Vec::new();
        walk_reply(&p, &mut offsets).unwrap();
        let at = usize::from(offsets[1]);
        p[at..at + 4].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        let info = walk_reply(&p, &mut offsets).unwrap();
        assert_eq!(info.min_ttl, Some(0));
        // The SOA's MINIMUM is the last 4 bytes before the additional A record.
        let soa_ttl_at = usize::from(offsets[2]);
        let rdlen = usize::from(u16::from_be_bytes([p[soa_ttl_at + 4], p[soa_ttl_at + 5]]));
        let min_at = soa_ttl_at + 6 + rdlen - 4;
        assert_eq!(&p[min_at..min_at + 4], &60u32.to_be_bytes());
        p[min_at..min_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(walk_reply(&p, &mut offsets).unwrap().soa_minimum, Some(0));
        assert_eq!(ttl_value(i32::MAX as u32), i32::MAX as u32);
    }

    /// An NXDOMAIN with one SOA in authority whose RDATA is `rdata` (owner: the root).
    fn soa_raw(rdata: &[u8]) -> Vec<u8> {
        let mut p = vec![0, 1, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0];
        p.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        p.extend_from_slice(&[0, 0, 6, 0, 1, 0, 0, 0, 60]);
        p.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        p.extend_from_slice(rdata);
        p
    }

    #[test]
    fn reply_soa_rdata_is_checked() {
        let fixed = [
            0u8, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 42,
        ];
        // Root MNAME and RNAME, then the 20 fixed bytes: fine.
        let mut ok = vec![0, 0];
        ok.extend_from_slice(&fixed);
        assert_eq!(
            walk_reply(&soa_raw(&ok), &mut Vec::new())
                .unwrap()
                .soa_minimum,
            Some(42)
        );
        // MNAME as a pointer to the question name is fine too.
        let mut ptr = vec![0xc0, 12, 0];
        ptr.extend_from_slice(&fixed);
        assert!(walk_reply(&soa_raw(&ptr), &mut Vec::new()).is_ok());
        let short = &ok[..ok.len() - 1];
        let mut long = ok.clone();
        long.push(0);
        // The MNAME's label runs past the RDATA (into nothing after it: truncated).
        for (rdata, err) in [
            (short.to_vec(), ParseError::MalformedSoa),
            (long, ParseError::MalformedSoa),
            (vec![0], ParseError::Name(crate::NameError::Truncated)),
        ] {
            assert_eq!(walk_reply(&soa_raw(&rdata), &mut Vec::new()), Err(err));
        }
        // MNAME ends past the RDATA's end: a 1-byte RDATA holding a label length. The SOA
        // is checked as the walk reaches it, before the extra bytes count as trailing data.
        let mut p = soa_raw(&[3]);
        p.extend_from_slice(b"abc\0");
        assert_eq!(
            walk_reply(&p, &mut Vec::new()),
            Err(ParseError::MalformedSoa)
        );
    }

    #[test]
    fn reply_envelope_errors() {
        let p = full_reply();
        let mut offsets = Vec::new();
        assert_eq!(
            walk_reply(&p[..11], &mut offsets),
            Err(ParseError::Truncated)
        );
        let mut two = p.clone();
        two[5] = 2;
        assert_eq!(
            walk_reply(&two, &mut offsets),
            Err(ParseError::QuestionCount(2))
        );
        let mut trailing = p.clone();
        trailing.push(0);
        assert_eq!(
            walk_reply(&trailing, &mut offsets),
            Err(ParseError::TrailingData)
        );
        assert!(walk_reply(&p[..p.len() - 1], &mut offsets).is_err());
    }
}
