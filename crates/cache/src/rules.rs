//! Which replies may be cached, and for how long (SPEC-cache §3, §5).

use fenrir_dns_wire::ReplyInfo;

use crate::CacheOptions;

/// RCODE NOERROR (RFC 1035 §4.1.1).
const NOERROR: u8 = 0;

/// Why a reply wasn't stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Skip {
    /// The cache's capacity is 0.
    #[error("the cache is off")]
    Disabled,
    /// The entry would cost more than an eighth of the capacity.
    #[error("reply too large for the cache")]
    TooLarge,
    /// The reply doesn't walk, isn't a response, isn't a QUERY, or hasn't exactly one question.
    #[error("malformed reply")]
    Malformed,
    /// TC=1: only part of the answer.
    #[error("truncated reply")]
    Truncated,
    /// An RCODE (or extended RCODE) that is never cached.
    #[error("reply RCODE isn't cached")]
    Rcode,
    /// A negative answer without an SOA in the authority section (RFC 2308 §5).
    #[error("negative answer without an SOA")]
    NoSoa,
    /// A TTL of 0: "don't cache" (RFC 1035 §3.2.1).
    #[error("zero TTL")]
    ZeroTtl,
}

/// How many seconds `info`'s reply may be served from the cache, or why not at all.
pub(crate) fn lifetime(info: &ReplyInfo, options: &CacheOptions) -> Result<u32, Skip> {
    let h = &info.header;
    if !h.qr || h.opcode != 0 || h.qdcount != 1 {
        return Err(Skip::Malformed);
    }
    if h.tc {
        return Err(Skip::Truncated);
    }
    if info.edns.is_some_and(|e| e.extended_rcode != 0) {
        return Err(Skip::Rcode);
    }
    let lifetime = match h.rcode {
        NOERROR if h.ancount > 0 => info.min_ttl.unwrap_or(0).min(options.max_ttl),
        // Negative answers: M3.4.
        NOERROR => return Err(Skip::NoSoa),
        _ => return Err(Skip::Rcode),
    };
    if lifetime == 0 {
        return Err(Skip::ZeroTtl);
    }
    Ok(lifetime)
}

/// A stored TTL as a cache must read it: values with the top bit set mean 0 (RFC 2181 §8).
pub(crate) fn ttl_value(raw: u32) -> u32 {
    if raw > i32::MAX.unsigned_abs() {
        0
    } else {
        raw
    }
}
