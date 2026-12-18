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
//! Over TCP (RFC 7766) each message has a 2-byte length prefix, a connection carries several
//! queries, and idle or slow connections are closed after a timeout.
//!
//! Everything runs on one thread (ADR-001): state is `Rc`/`Cell`, there are no `Send` bounds,
//! and every resource (in-flight tasks, connections, message sizes, idle time) is bounded. The contract is
//! `SPEC-dns-server.md`.

// Network data must never be indexed without a bounds check (SPEC.md §8).
#![deny(clippy::indexing_slicing)]

mod acl;
mod rate;
pub use rate::{RateLimit, RateOptions};
mod admit;
mod pktinfo;
mod stats;
mod tcp;
mod udp;

use std::cell::{Cell, RefCell};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_wire::QueryView;

pub use acl::{ClientAcl, InterfaceSource, InvalidIpNet, IpNet, SystemInterfaces};
pub use stats::StatsSnapshot;
pub use tcp::TcpListener;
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
    /// The address the query arrived on, also on a wildcard socket (from `IP_PKTINFO` for
    /// UDP, the connection's local address for TCP). Replies leave from it.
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

/// Limits and socket settings. Defaults are in SPEC-dns-server §9.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    /// Per-client fixed-window admission (SPEC-rate-limit), shared across UDP and TCP.
    pub rate_limit: RateOptions,
    /// Queries being handled at once, shared by all UDP listeners. Beyond it, datagrams are
    /// dropped (the client retries).
    pub udp_in_flight: usize,
    /// Open TCP connections, shared by all TCP listeners. Beyond it, new ones are closed.
    pub tcp_connections: usize,
    /// How long a TCP connection may take to deliver its next complete query (from the end
    /// of the previous reply), and to accept a reply (RFC 7766 §6.2.3). Default 10 s.
    pub tcp_idle_timeout: Duration,
    /// Queries one TCP connection may have in flight at once (RFC 7766 §6.2.1.1). At the
    /// cap, the connection stops reading until one finishes. Default 16; 0 counts as 1.
    pub tcp_queries_per_connection: usize,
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
            rate_limit: RateOptions::default(),
            udp_in_flight: 512,
            tcp_connections: 64,
            tcp_idle_timeout: Duration::from_secs(10),
            tcp_queries_per_connection: 16,
            max_udp_payload: 1232,
            recv_buffer_size: None,
            send_buffer_size: None,
        }
    }
}

/// State shared by all listeners of one server, on the runtime thread.
struct Shared<H> {
    handler: H,
    closing: Cell<bool>,
    children: RefCell<tokio::task::JoinSet<()>>,
    rate: RefCell<Option<RateLimit>>,
    options: ServerOptions,
    acl: ClientAcl,
    stats: Stats,
    udp_in_flight: Rc<Cell<usize>>,
    tcp_connections: Rc<Cell<usize>>,
}

/// One handler plus its listeners. Bind every socket first, then `run` each listener as a
/// local task on the `LocalRuntime` (ADR-001).
pub struct Server<H> {
    shared: Rc<Shared<H>>,
}

impl<H: Handler + 'static> Server<H> {
    /// Creates a server with the default ACL: loopback and the host's own subnets
    /// ([`ClientAcl::system`]). Nothing is bound yet.
    pub fn new(handler: H, options: ServerOptions) -> Self {
        Self::with_acl(handler, options, ClientAcl::system())
    }

    /// Creates a server that answers only the clients `acl` allows (ADR-007).
    pub fn with_acl(handler: H, options: ServerOptions, acl: ClientAcl) -> Self {
        Self {
            shared: Rc::new(Shared {
                handler,
                closing: Cell::new(false),
                children: RefCell::new(tokio::task::JoinSet::new()),
                rate: RefCell::new(RateLimit::new(options.rate_limit).ok()),
                options,
                acl,
                stats: Stats::default(),
                udp_in_flight: Rc::new(Cell::new(0)),
                tcp_connections: Rc::new(Cell::new(0)),
            }),
        }
    }

    /// Binds a UDP listener. Must be called inside the runtime (it registers the socket).
    pub fn bind_udp(&self, addr: SocketAddr) -> io::Result<UdpListener<H>> {
        UdpListener::bind(Rc::clone(&self.shared), addr)
    }

    /// Binds a TCP listener. Must be called inside the runtime (it registers the socket).
    pub fn bind_tcp(&self, addr: SocketAddr) -> io::Result<TcpListener<H>> {
        TcpListener::bind(Rc::clone(&self.shared), addr)
    }

    /// Refuse new work and drain admitted tasks for at most `grace`, then cancel leftovers.
    pub async fn shutdown(&self, grace: Duration) {
        self.shared.closing.set(true);
        let mut children = std::mem::replace(
            &mut *self.shared.children.borrow_mut(),
            tokio::task::JoinSet::new(),
        );
        let _ = tokio::time::timeout(grace, async {
            while children.join_next().await.is_some() {}
        })
        .await;
        children.abort_all();
        while children.join_next().await.is_some() {}
    }

    /// Current counter values.
    pub fn stats(&self) -> StatsSnapshot {
        self.shared.stats.snapshot()
    }
}

/// One unit of a capped resource (a UDP task, a TCP connection). Dropping it frees the unit,
/// also when its task is cancelled (e.g. at shutdown).
struct Slot(Rc<Cell<usize>>);

impl Slot {
    fn acquire(count: &Rc<Cell<usize>>, max: usize) -> Option<Self> {
        (count.get() < max).then(|| {
            count.set(count.get() + 1);
            Self(Rc::clone(count))
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}
