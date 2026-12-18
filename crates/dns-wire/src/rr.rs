//! Walking the answer, authority and additional sections (RFC 1035 §4.1.3).
//!
//! Each resource record is an owner name, 10 fixed bytes (TYPE, CLASS, TTL, RDLENGTH) and
//! RDLENGTH bytes of RDATA. The walk checks only that envelope: names are bounded, every
//! RDLENGTH fits the packet, and the declared counts are exactly what the packet holds.
//! RDATA stays opaque, except OPT's options (RFC 6891 §6.1.2).

use crate::edns::{Edns, options_well_formed};
use crate::header::{Header, ParseError};
use crate::name::skip_name;

/// OPT pseudo-record (RFC 6891 §6.1.1).
pub(crate) const TYPE_OPT: u16 = 41;
/// SIG, as used by SIG(0) transaction signatures (RFC 2931).
const TYPE_SIG: u16 = 24;
/// TSIG transaction signature (RFC 8945).
const TYPE_TSIG: u16 = 250;

/// What the walk found, also when it stopped at an error.
#[derive(Debug, Default)]
pub(crate) struct Sections {
    /// The first OPT whose envelope was complete.
    pub(crate) edns: Option<Edns>,
    /// Where that OPT starts, and how many additional records precede it.
    pub(crate) opt_at: Option<(usize, u16)>,
    /// A TSIG or SIG record is in the additional section.
    pub(crate) signed: bool,
}

/// The section a record is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Answer,
    Authority,
    Additional,
}

/// One record's envelope, as the walk saw it. The RDATA is `rdata_start..end`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Record {
    pub(crate) section: Section,
    pub(crate) rtype: u16,
    pub(crate) class: u16,
    pub(crate) owner_at: usize,
    /// Where the 4-byte TTL field starts.
    pub(crate) ttl_at: usize,
    pub(crate) ttl: u32,
    pub(crate) rdata_start: usize,
    pub(crate) end: usize,
}

/// Walks every record after the question, which ends at `start`. Fills `found` as it
/// goes, so a caller can still see an OPT identified before an error.
pub(crate) fn walk(
    packet: &[u8],
    header: &Header,
    start: usize,
    found: &mut Sections,
) -> Result<(), ParseError> {
    walk_with(packet, header, start, found, |_| Ok(()))
}

/// [`walk`], calling `visit` with each record's envelope before its OPT checks. An error
/// from `visit` stops the walk.
pub(crate) fn walk_with(
    packet: &[u8],
    header: &Header,
    start: usize,
    found: &mut Sections,
    mut visit: impl FnMut(&Record) -> Result<(), ParseError>,
) -> Result<(), ParseError> {
    let mut pos = start;
    let sections = [
        (Section::Answer, header.ancount),
        (Section::Authority, header.nscount),
        (Section::Additional, header.arcount),
    ];
    for (section, count) in sections {
        for index in 0..count {
            pos = record(packet, pos, (section, index), found, &mut visit)?;
        }
    }
    if pos == packet.len() {
        Ok(())
    } else {
        Err(ParseError::TrailingData)
    }
}

/// Checks one record at `pos`, the `index`th of its section, and returns the offset after it.
fn record(
    packet: &[u8],
    pos: usize,
    (section, index): (Section, u16),
    found: &mut Sections,
    visit: &mut impl FnMut(&Record) -> Result<(), ParseError>,
) -> Result<usize, ParseError> {
    let name_end = skip_name(packet, pos)?;
    let [t0, t1, c0, c1, ttl0, ttl1, ttl2, ttl3, l0, l1] = *packet
        .get(name_end..)
        .and_then(<[u8]>::first_chunk::<10>)
        .ok_or(ParseError::Truncated)?;
    let rdata_start = name_end + 10;
    let end = rdata_start + usize::from(u16::from_be_bytes([l0, l1]));
    let rdata = packet.get(rdata_start..end).ok_or(ParseError::Truncated)?;
    let rtype = u16::from_be_bytes([t0, t1]);
    visit(&Record {
        section,
        rtype,
        class: u16::from_be_bytes([c0, c1]),
        owner_at: pos,
        ttl_at: name_end + 4,
        ttl: u32::from_be_bytes([ttl0, ttl1, ttl2, ttl3]),
        rdata_start,
        end,
    })?;
    if section == Section::Additional && matches!(rtype, TYPE_TSIG | TYPE_SIG) {
        found.signed = true;
    }
    if rtype != TYPE_OPT {
        return Ok(end);
    }
    if found.edns.is_some() {
        return Err(ParseError::DuplicateOpt);
    }
    let class = u16::from_be_bytes([c0, c1]);
    found.edns = Some(Edns::from_fields(class, [ttl0, ttl1, ttl2, ttl3]));
    if section != Section::Additional {
        return Err(ParseError::OptOutsideAdditional);
    }
    found.opt_at = Some((pos, index));
    // The owner must be the root, written as one zero byte, not a pointer (RFC 6891 §6.1.2).
    if name_end != pos + 1 {
        return Err(ParseError::NonRootOpt);
    }
    if !options_well_formed(rdata) {
        return Err(ParseError::MalformedOption);
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use crate::{Edns, NameError, ParseError, QueryView};

    /// A query for `a.` A IN with the given records in answer, authority and additional.
    fn msg(an: &[Vec<u8>], ns: &[Vec<u8>], ar: &[Vec<u8>]) -> Vec<u8> {
        let count = |v: &[Vec<u8>]| u16::try_from(v.len()).unwrap().to_be_bytes();
        let mut p = vec![0, 1, 0x01, 0, 0, 1];
        for c in [count(an), count(ns), count(ar)] {
            p.extend_from_slice(&c);
        }
        p.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        for rr in an.iter().chain(ns).chain(ar) {
            p.extend_from_slice(rr);
        }
        p
    }

    fn rr(owner: &[u8], rtype: u16, class: u16, ttl: [u8; 4], rdata: &[u8]) -> Vec<u8> {
        let mut r = owner.to_vec();
        r.extend_from_slice(&rtype.to_be_bytes());
        r.extend_from_slice(&class.to_be_bytes());
        r.extend_from_slice(&ttl);
        r.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        r.extend_from_slice(rdata);
        r
    }

    fn opt(size: u16, ttl: [u8; 4], rdata: &[u8]) -> Vec<u8> {
        rr(&[0], 41, size, ttl, rdata)
    }

    /// An A record owned by the question name (pointer to offset 12).
    fn a_record() -> Vec<u8> {
        rr(&[0xc0, 12], 1, 1, [0, 0, 0, 60], &[192, 0, 2, 1])
    }

    fn parse(p: &[u8]) -> Result<QueryView<'_>, ParseError> {
        QueryView::parse(p)
    }

    #[test]
    fn edns_absent() {
        let p = msg(&[], &[], &[]);
        let q = parse(&p).unwrap();
        assert_eq!(q.edns(), None);
        assert!(!q.key().dnssec_ok && !q.is_signed());
    }

    #[test]
    fn edns_payload_size_is_raw() {
        for size in [0, 511, 512, 1232, 65_535] {
            let p = msg(&[], &[], &[opt(size, [0; 4], &[])]);
            assert_eq!(parse(&p).unwrap().edns().unwrap().udp_payload_size, size);
        }
    }

    #[test]
    fn edns_flags_version_and_extended_rcode() {
        let p = msg(&[], &[], &[opt(1232, [0x12, 3, 0x80, 0], &[])]);
        let q = parse(&p).unwrap();
        let expected = Edns {
            udp_payload_size: 1232,
            dnssec_ok: true,
            version: 3,
            extended_rcode: 0x12,
        };
        assert_eq!(q.edns(), Some(expected));
        assert!(q.key().dnssec_ok);
        // Unknown flag bits are ignored; DO alone decides.
        let p = msg(&[], &[], &[opt(1232, [0, 0, 0x7f, 0xff], &[])]);
        let q = parse(&p).unwrap();
        assert!(!q.edns().unwrap().dnssec_ok && !q.key().dnssec_ok);
    }

    #[test]
    fn edns_do_bit_splits_the_key() {
        let with = |ttl| parse(&msg(&[], &[], &[opt(1232, ttl, &[])])).unwrap().key();
        assert_ne!(with([0, 0, 0x80, 0]), with([0, 0, 0, 0]));
        // Payload size and absence of OPT don't matter when DO is clear.
        assert_eq!(
            with([0, 0, 0, 0]),
            parse(&msg(&[], &[], &[])).unwrap().key()
        );
    }

    #[test]
    fn edns_options_are_skipped_when_well_formed() {
        // Cookie (10) with 8 bytes, then an empty unknown option.
        let mut rdata = vec![0, 10, 0, 8];
        rdata.extend_from_slice(&[7; 8]);
        rdata.extend_from_slice(&[0xff, 0x00, 0, 0]);
        assert!(parse(&msg(&[], &[], &[opt(1232, [0; 4], &rdata)])).is_ok());
    }

    #[test]
    fn edns_malformed_options_rejected() {
        for rdata in [&[0, 10, 0][..], &[0, 10, 0, 2, 1][..], &[0, 1, 0, 0, 9][..]] {
            let p = msg(&[], &[], &[opt(1232, [0; 4], rdata)]);
            assert_eq!(
                parse(&p).unwrap_err(),
                ParseError::MalformedOption,
                "{rdata:?}"
            );
        }
    }

    #[test]
    fn edns_duplicate_opt_rejected() {
        let p = msg(&[], &[], &[opt(1232, [0; 4], &[]), opt(512, [0; 4], &[])]);
        assert_eq!(parse(&p).unwrap_err(), ParseError::DuplicateOpt);
    }

    #[test]
    fn edns_non_root_owner_rejected() {
        // A real label, and a pointer to a root byte: neither is a literal zero byte.
        let named = rr(&[1, b'x', 0], 41, 1232, [0; 4], &[]);
        let pointer = rr(&[0xc0, 14], 41, 1232, [0; 4], &[]);
        for record in [named, pointer] {
            let p = msg(&[], &[], &[record]);
            assert_eq!(parse(&p).unwrap_err(), ParseError::NonRootOpt);
        }
    }

    #[test]
    fn edns_opt_outside_additional_rejected() {
        let o = opt(1232, [0; 4], &[]);
        for p in [msg(std::slice::from_ref(&o), &[], &[]), msg(&[], &[o], &[])] {
            assert_eq!(parse(&p).unwrap_err(), ParseError::OptOutsideAdditional);
        }
    }

    #[test]
    fn edns_records_in_every_section_are_walked() {
        let p = msg(
            &[a_record()],
            &[a_record()],
            &[a_record(), opt(1232, [0; 4], &[])],
        );
        assert!(parse(&p).unwrap().edns().is_some());
        // Owners are opaque wire names: any label byte is fine there.
        let odd = rr(&[2, 0xff, b'.', 0], 16, 1, [0; 4], &[0]);
        assert!(parse(&msg(&[odd], &[], &[])).is_ok());
    }

    #[test]
    fn edns_record_envelope_bounds() {
        let mut short_rdata = msg(&[a_record()], &[], &[]);
        short_rdata.pop();
        let mut short_fixed = msg(&[], &[], &[]);
        short_fixed[7] = 1; // ANCOUNT 1, then 3 bytes of a record
        short_fixed.extend_from_slice(&[0, 0, 1]);
        for p in [short_rdata, short_fixed] {
            assert_eq!(parse(&p).unwrap_err(), ParseError::Truncated);
        }
        // NSCOUNT says one more record than present: the owner name is missing.
        let mut missing = msg(&[a_record()], &[], &[]);
        missing[9] = 1;
        assert_eq!(
            parse(&missing).unwrap_err(),
            ParseError::Name(NameError::Truncated)
        );
        let bad_owner = msg(&[rr(&[0xc0, 99], 1, 1, [0; 4], &[])], &[], &[]);
        assert_eq!(
            parse(&bad_owner).unwrap_err(),
            ParseError::Name(NameError::NonBackwardPointer)
        );
    }

    #[test]
    fn edns_trailing_data_rejected() {
        let mut p = msg(&[], &[], &[opt(1232, [0; 4], &[])]);
        p.push(0);
        assert_eq!(parse(&p).unwrap_err(), ParseError::TrailingData);
    }

    #[test]
    fn edns_tsig_and_sig_mark_the_query_signed() {
        for rtype in [250, 24] {
            let sig = rr(&[0], rtype, 255, [0; 4], &[1, 2, 3]);
            let p = msg(&[], &[], &[opt(1232, [0; 4], &[]), sig.clone()]);
            assert!(parse(&p).unwrap().is_signed(), "{rtype}");
            // Only in the additional section.
            assert!(!parse(&msg(&[sig], &[], &[])).unwrap().is_signed());
        }
    }
}
