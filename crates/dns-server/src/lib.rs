//! DNS listeners: receive queries, decide which deserve an answer, and hand the rest to a
//! [`Handler`].
//!
//! A DNS server receives queries over UDP (one message per datagram, RFC 1035 §4.2.1) and
//! TCP (RFC 7766). Before any blocking or forwarding logic sees a message, the server applies
//! the protocol's admission rules: too short or too long → dropped, a response (QR=1) →
//! dropped so two servers can't bounce messages forever, malformed → FORMERR (RFC 1035
//! §4.1.1), unknown EDNS version → BADVERS (RFC 6891 §6.1.3). Only a well-formed query
//! reaches the handler, already parsed. A UDP reply larger than the client can take is
//! replaced by a truncated one (TC=1), and the client retries over TCP (RFC 1035 §4.2.1).
//!
//! Everything runs on one thread (ADR-001): state is `Rc`/`Cell`, there are no `Send` bounds,
//! and every resource (in-flight tasks, message sizes) is bounded. The contract is
//! `SPEC-dns-server.md`.

// Network data must never be indexed without a bounds check (SPEC.md §8).
#![deny(clippy::indexing_slicing)]

mod admit;
mod stats;
mod udp;

use std::cell::Cell;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use fenrir_dns_wire::QueryView;

pub use stats::StatsSnapshot;
pub use udp::UdpListener;

use stats::Stats;

/// Largest query the server accepts, in bytes (SPEC-dns-server §4, rule 1). Real queries are
/// under ~600 bytes even with EDNS padding; the cap bounds per-task copies.
pub const MAX_QUERY_LEN: usize = 4_096;

/// What the server hands to the hot path.
#[derive(Debug)]
pub struct Request<'a> {
    /// The parsed query; it borrows the packet (`query.packet()`).
    pub query: QueryView<'a>,
    /// Who sent the query.
    pub client: SocketAddr,
    /// The address the query arrived on. Until M1.20 this is the listener's bound IP,
    /// which is unspecified (`0.0.0.0`/`::`) on a wildcard socket.
    pub local: IpAddr,
    /// How the query arrived.
    pub protocol: Protocol,
}

/// The transport a query arrived on. Named `Protocol` so it doesn't clash with the upstream
/// crate's `Transport` trait. It carries no size limit: the server owns truncation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// One query per datagram.
    Udp,
    /// Length-prefixed messages on a stream (RFC 7766 §8).
    Tcp,
}

/// What the handler decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Send the reply written to `out`.
    Reply,
    /// Send nothing.
    Drop,
}

/// The hot path behind the server: the forwarder in M1, the pipeline from M2.
// Single-threaded by design (ADR-001): the futures must not need a `Send` bound, which is
// exactly what this lint warns about.
#[allow(async_fn_in_trait)]
pub trait Handler {
    /// Writes the complete reply into `out` (cleared, capacity reused) and returns
    /// [`Outcome::Reply`], or returns [`Outcome::Drop`] to stay silent. Setting the reply's
    /// ID is the handler's job.
    async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome;
}

/// Limits and socket settings. Defaults are in SPEC-dns-server §9; the TCP settings join
/// with M1.18.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    /// Queries being handled at once, shared by all UDP listeners. Beyond it, datagrams are
    /// dropped (the client retries).
    pub udp_in_flight: usize,
    /// Largest UDP reply, whatever size the client advertises (default 1232, DNS Flag Day
    /// 2020: avoids IP fragmentation). Used within 512..=4096.
    pub max_udp_payload: u16,
    /// Kernel receive buffer (`SO_RCVBUF`); `None` keeps the OS default.
    pub recv_buffer_size: Option<usize>,
    /// Kernel send buffer (`SO_SNDBUF`); `None` keeps the OS default.
    pub send_buffer_size: Option<usize>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            udp_in_flight: 512,
            max_udp_payload: 1232,
            recv_buffer_size: None,
            send_buffer_size: None,
        }
    }
}

/// State shared by all listeners of one server, on the runtime thread.
struct Shared<H> {
    handler: H,
    options: ServerOptions,
    stats: Stats,
    udp_in_flight: Rc<Cell<usize>>,
}

/// One handler plus its listeners. Bind every socket first, then `run` each listener as a
/// local task on the `LocalRuntime` (ADR-001).
pub struct Server<H> {
    shared: Rc<Shared<H>>,
}

impl<H: Handler + 'static> Server<H> {
    /// Creates a server; nothing is bound yet.
    pub fn new(handler: H, options: ServerOptions) -> Self {
        Self {
            shared: Rc::new(Shared {
                handler,
                options,
                stats: Stats::default(),
                udp_in_flight: Rc::new(Cell::new(0)),
            }),
        }
    }

    /// Binds a UDP listener. Must be called inside the runtime (it registers the socket).
    pub fn bind_udp(&self, addr: SocketAddr) -> io::Result<UdpListener<H>> {
        UdpListener::bind(Rc::clone(&self.shared), addr)
    }

    /// Current counter values.
    pub fn stats(&self) -> StatsSnapshot {
        self.shared.stats.snapshot()
    }
}
