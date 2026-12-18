//! One event per query, for the query log (SPEC-pipeline §2, plan Q8).

use std::net::IpAddr;
use std::time::Duration;

use fenrir_dns_server::Protocol;
use fenrir_dns_wire::NameBuf;
use fenrir_policy::{BlockReason, ForwardReason};

/// What happened to one query. Borrows the name; M4's query log interns it.
#[derive(Clone, Copy, Debug)]
pub struct QueryEvent<'a> {
    /// Who asked.
    pub client: IpAddr,
    /// The normalized question name.
    pub qname: &'a NameBuf,
    /// The question type.
    pub qtype: u16,
    /// How the query arrived.
    pub protocol: Protocol,
    /// What the pipeline did.
    pub status: Status,
    /// The reply's RCODE (header bits; 0 when nothing was sent).
    pub rcode: u8,
    /// Which upstream answered (its index in config order), if forwarded.
    pub upstream: Option<u8>,
    /// Time from receiving the query in the pipeline to the reply being written.
    pub duration: Duration,
}

/// What the pipeline did with a query (SPEC-pipeline §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// A configured local record or built-in hostname answered.
    Local,
    /// A reachable CNAME target was blocked by the current client's rules.
    Cname(BlockReason),
    /// Policy said forward, and the resolver answered.
    Forwarded(ForwardReason),
    /// Policy said forward, and the cache answered (SPEC-pipeline §3a).
    Cached(ForwardReason),
    /// Answered locally as blocked.
    Blocked(BlockReason),
    /// Opcode other than QUERY: NOTIMP.
    NotImplemented,
    /// A signed query or a zone transfer: REFUSED.
    Refused,
    /// The resolver failed, or its reply couldn't be made the client's: SERVFAIL.
    ServFail,
}

/// Where events go. `record` runs on the hot path: it must not block, and in steady state
/// it must not allocate (M4: a `try_send` of a fixed-size event).
pub trait QueryEventSink {
    /// Takes one query's event.
    fn record(&self, event: &QueryEvent<'_>);
}

/// Drops every event (M2: there is no query log yet).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSink;

impl QueryEventSink for NoopSink {
    fn record(&self, _event: &QueryEvent<'_>) {}
}
