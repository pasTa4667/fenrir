//! EDNS(0) (RFC 6891): the OPT pseudo-record that extends a DNS message.
//!
//! OPT reuses the RR envelope with new meanings: CLASS is the sender's UDP payload size,
//! TTL holds the extended RCODE (upper 8 bits), the EDNS version and flags, of which only
//! DO, "DNSSEC OK" (RFC 3225), is assigned. RDATA is a list of `(code, length, data)`
//! options. A message has at most one OPT, in the additional section, owned by the root.

/// The UDP payload size Fenrir advertises (DNS Flag Day 2020): large enough for most
/// answers, small enough to avoid IP fragmentation. SPEC-dns-wire §5.
pub(crate) const OUR_PAYLOAD_SIZE: u16 = 1232;
/// The Padding option (RFC 7830 §3).
pub(crate) const OPTION_PADDING: u16 = 12;
/// DO is the top bit of the flags (RFC 3225 §3).
const DO_BIT: u8 = 0x80;

/// The decoded OPT record of a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edns {
    /// The sender's UDP payload size, raw (values under 512 mean 512, RFC 6891 §6.2.5;
    /// that clamping is the server's job).
    pub udp_payload_size: u16,
    /// DNSSEC OK: the sender wants DNSSEC records (RFC 3225).
    pub dnssec_ok: bool,
    /// EDNS version; only 0 is defined. Higher versions get BADVERS (RFC 6891 §6.1.3).
    pub version: u8,
    /// Upper 8 bits of the 12-bit RCODE (RFC 6891 §6.1.3).
    pub extended_rcode: u8,
}

impl Edns {
    /// Decodes the OPT fields from its CLASS and TTL bytes.
    pub(crate) fn from_fields(class: u16, ttl: [u8; 4]) -> Self {
        let [extended_rcode, version, flags, _] = ttl;
        Self {
            udp_payload_size: class,
            dnssec_ok: flags & DO_BIT != 0,
            version,
            extended_rcode,
        }
    }
}

/// Checks that OPT RDATA is a sequence of complete options (RFC 6891 §6.1.2).
pub(crate) fn options_well_formed(mut rdata: &[u8]) -> bool {
    while !rdata.is_empty() {
        let Some(([_, _, l0, l1], rest)) = rdata.split_first_chunk::<4>().map(|(h, r)| (*h, r))
        else {
            return false;
        };
        let Some(rest) = rest.get(usize::from(u16::from_be_bytes([l0, l1]))..) else {
            return false;
        };
        rdata = rest;
    }
    true
}

/// Appends a minimal OPT: root owner, our payload size, version 0, DO as given, the upper
/// RCODE bits, no options (RFC 6891 §6.1.2). 11 bytes.
pub(crate) fn write_opt(out: &mut Vec<u8>, dnssec_ok: bool, extended_rcode: u8) {
    let flags = if dnssec_ok { DO_BIT } else { 0 };
    out.push(0); // root owner
    out.extend_from_slice(&41_u16.to_be_bytes());
    out.extend_from_slice(&OUR_PAYLOAD_SIZE.to_be_bytes());
    out.extend_from_slice(&[extended_rcode, 0, flags, 0]);
    out.extend_from_slice(&[0, 0]); // RDLENGTH
}
