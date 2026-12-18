//! Allocation-free authoritative local answers (RFC 1035 §4.1.3, RFC 3596).
use crate::{BlockedAnswer, BlockedReply, NameBuf, QueryView, write_blocked};
use std::net::IpAddr;
/// Typed local RDATA; names are normalized and bounded before snapshot publication.
#[derive(Clone, Debug)]
pub enum LocalData {
    /// A or AAAA according to address family.
    Address(IpAddr),
    /// RFC 1035 CNAME.
    Cname(NameBuf),
    /// RFC 1035 PTR.
    Ptr(NameBuf),
}
/// A complete local RR; the output buffer belongs to the caller.
#[derive(Clone, Debug)]
pub struct LocalRecord {
    /// RR owner.
    pub name: NameBuf,
    /// Typed data.
    pub data: LocalData,
    /// TTL seconds.
    pub ttl: u32,
}
impl LocalRecord {
    /// DNS record type implied by RDATA.
    pub fn rrtype(&self) -> u16 {
        match self.data {
            LocalData::Address(IpAddr::V4(_)) => 1,
            LocalData::Address(IpAddr::V6(_)) => 28,
            LocalData::Cname(_) => 5,
            LocalData::Ptr(_) => 12,
        }
    }
}
/// Write up to 32 prevalidated RRs, echoing EDNS without EDE. Returns false above the bound.
/// Known local names are authoritative even for NODATA. Non-IN questions receive NODATA.
pub fn write_local(
    q: &QueryView<'_>,
    records: &[LocalRecord],
    payload: u16,
    out: &mut Vec<u8>,
) -> bool {
    if records.len() > 32 {
        return false;
    }
    write_blocked(
        q,
        &BlockedReply {
            answer: BlockedAnswer::NoData,
            ttl: 0,
            payload_size: payload,
            ede: None,
        },
        out,
    );
    let mut opt = [0u8; 11];
    if q.edns().is_some() {
        let start = out.len().saturating_sub(11);
        if let Some(bytes) = out.get(start..) {
            opt.copy_from_slice(bytes);
        }
        out.truncate(start);
    }
    let records = if q.qclass() == 1 { records } else { &[] };
    for rr in records {
        name(out, &rr.name);
        out.extend_from_slice(&rr.rrtype().to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&rr.ttl.to_be_bytes());
        let at = out.len();
        out.extend_from_slice(&[0, 0]);
        let start = out.len();
        match &rr.data {
            LocalData::Address(IpAddr::V4(a)) => out.extend_from_slice(&a.octets()),
            LocalData::Address(IpAddr::V6(a)) => out.extend_from_slice(&a.octets()),
            LocalData::Cname(n) | LocalData::Ptr(n) => name(out, n),
        }
        let length = u16::try_from(out.len() - start).unwrap_or(0);
        if let Some(field) = out.get_mut(at..at + 2) {
            field.copy_from_slice(&length.to_be_bytes());
        }
    }
    if let Some(field) = out.get_mut(6..8) {
        field.copy_from_slice(&u16::try_from(records.len()).unwrap_or(0).to_be_bytes());
    }
    if let Some(flags) = out.get_mut(2) {
        *flags |= 4;
    }
    if q.edns().is_some() {
        out.extend_from_slice(&opt);
    }
    true
}
fn name(out: &mut Vec<u8>, n: &NameBuf) {
    if !n.as_str().is_empty() {
        for label in n.as_str().split('.') {
            out.push(u8::try_from(label.len()).unwrap_or(0));
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
}
