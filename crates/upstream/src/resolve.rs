//! The [`Resolve`] trait: how an answer for a question is obtained (ADR-005).

use std::time::Duration;

use fenrir_dns_wire::QueryKey;

/// How an answer is obtained: the [`Forwarder`](crate::Forwarder) now, the recursor (M8)
/// and the DNSSEC validator (M9) later. The daemon picks one with an enum (ADR-005).
// Single-threaded by design (ADR-001): no `Send` bound on the futures.
#[allow(async_fn_in_trait)]
pub trait Resolve {
    /// Writes a complete DNS response for `key` into `out` (cleared first, left empty on
    /// error). Its ID is arbitrary: the caller patches in the client's ID and question case.
    async fn resolve(
        &self,
        key: &QueryKey,
        route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError>;
}

/// Which upstream group a query goes to. M1 has only [`RouteId::DEFAULT`]; conditional
/// forwarding (M4) adds more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RouteId(pub u16);

impl RouteId {
    /// The configured upstreams.
    pub const DEFAULT: RouteId = RouteId(0);
}

/// Where an answer came from, for logs and stats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolveMeta {
    /// Index of the upstream that answered, in configuration order.
    pub upstream: u8,
    /// Round-trip time of the attempt that answered.
    pub rtt: Duration,
}

/// Why no answer was obtained. The daemon answers the client with SERVFAIL for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// The total deadline passed.
    #[error("no answer before the total deadline")]
    Timeout,
    /// Every upstream failed fast (I/O error, REFUSED, NOTIMP, FORMERR) before the deadline.
    #[error("every upstream failed")]
    AllFailed,
    /// Too many upstream queries in flight; nothing was sent.
    #[error("too many upstream queries in flight")]
    Overloaded,
}
