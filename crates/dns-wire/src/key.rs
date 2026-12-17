//! The one definition of "the same question", shared by the cache and in-flight merging (ADR-008).

use crate::name::NameBuf;

/// What makes two queries "the same" for caching and merging. Built by
/// [`QueryView::key`](crate::QueryView::key) without allocating.
///
/// Ignores the ID, the qname's letter case, RD, the EDNS payload size and options: the
/// upstream query is rebuilt from the key, not forwarded byte for byte. Keeps DO and CD,
/// because a validating upstream answers CD=0 and CD=1 differently (RFC 4035 §3.2.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QueryKey {
    /// Normalized question name: lowercase (RFC 4343), no trailing dot.
    pub qname: NameBuf,
    /// Question type, e.g. 1 = A, 28 = AAAA.
    pub qtype: u16,
    /// Question class, normally 1 = IN.
    pub qclass: u16,
    /// EDNS DO bit (RFC 3225). Always `false` until OPT parsing lands (M1.15).
    pub dnssec_ok: bool,
    /// CD bit from the header (RFC 4035 §3.2.2).
    pub checking_disabled: bool,
}
