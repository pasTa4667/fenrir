//! Server counters: plain `Cell`s, because only the runtime thread touches them (ADR-001).

use std::cell::Cell;

/// Counter values at one moment (SPEC-dns-server §9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot {
    /// UDP datagrams received.
    pub udp_received: u64,
    /// TCP connections accepted (within the cap).
    pub tcp_accepted: u64,
    /// Messages under 12 bytes or over `MAX_QUERY_LEN`, dropped.
    pub short_or_oversize: u64,
    /// Responses (QR=1) dropped.
    pub response_dropped: u64,
    /// FORMERR replies sent for malformed queries.
    pub formerr: u64,
    /// REFUSED replies sent to clients outside the ACL.
    pub refused: u64,
    /// BADVERS replies sent for an unknown EDNS version.
    pub badvers: u64,
    /// UDP replies replaced by a truncated (TC=1) reply.
    pub truncated: u64,
    /// UDP queries dropped because `udp_in_flight` was reached.
    pub udp_overload: u64,
    /// TCP connections closed at once because `tcp_connections` was reached.
    pub tcp_rejected: u64,
    /// TCP connections closed because a frame or a write took longer than the idle timeout.
    pub tcp_idle_closed: u64,
    /// Handler replies under 12 bytes, not sent.
    pub bad_handler_reply: u64,
    /// Socket receive or send errors.
    pub io_errors: u64,
}

#[derive(Default)]
pub(crate) struct Stats {
    pub(crate) udp_received: Cell<u64>,
    pub(crate) tcp_accepted: Cell<u64>,
    pub(crate) short_or_oversize: Cell<u64>,
    pub(crate) response_dropped: Cell<u64>,
    pub(crate) formerr: Cell<u64>,
    pub(crate) refused: Cell<u64>,
    pub(crate) badvers: Cell<u64>,
    pub(crate) truncated: Cell<u64>,
    pub(crate) udp_overload: Cell<u64>,
    pub(crate) tcp_rejected: Cell<u64>,
    pub(crate) tcp_idle_closed: Cell<u64>,
    pub(crate) bad_handler_reply: Cell<u64>,
    pub(crate) io_errors: Cell<u64>,
}

/// Adds one to a counter.
pub(crate) fn bump(counter: &Cell<u64>) {
    counter.set(counter.get().saturating_add(1));
}

impl Stats {
    pub(crate) fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            udp_received: self.udp_received.get(),
            tcp_accepted: self.tcp_accepted.get(),
            short_or_oversize: self.short_or_oversize.get(),
            response_dropped: self.response_dropped.get(),
            formerr: self.formerr.get(),
            refused: self.refused.get(),
            badvers: self.badvers.get(),
            truncated: self.truncated.get(),
            udp_overload: self.udp_overload.get(),
            tcp_rejected: self.tcp_rejected.get(),
            tcp_idle_closed: self.tcp_idle_closed.get(),
            bad_handler_reply: self.bad_handler_reply.get(),
            io_errors: self.io_errors.get(),
        }
    }
}
