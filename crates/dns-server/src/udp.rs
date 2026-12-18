//! UDP listener: one query per datagram, one reply per query (RFC 1035 §4.2.1).
//!
//! The receive loop applies the admission rules inline, so garbage costs no task and no
//! allocation. Each admitted query is copied and handled in its own local task, so a slow
//! upstream never delays other clients. The number of such tasks is capped. Every reply
//! leaves from the address its query arrived on (`pktinfo`).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

use fenrir_dns_wire::{QueryView, write_truncated};
use socket2::{Domain, Socket, Type};
use tokio::net::UdpSocket;
use tracing::{debug, info, trace};

use crate::admit::{Admission, admit};
use crate::pktinfo::{self, Arrival};
use crate::stats::bump;
use crate::{Handler, MAX_QUERY_LEN, Outcome, Protocol, Request, Shared, Slot};

/// A bound UDP socket, ready to [`run`](Self::run).
pub struct UdpListener<H> {
    shared: Rc<Shared<H>>,
    socket: Rc<UdpSocket>,
    local_addr: SocketAddr,
}

impl<H: Handler + 'static> UdpListener<H> {
    pub(crate) fn bind(shared: Rc<Shared<H>>, addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
        if addr.is_ipv6() {
            // Lets `0.0.0.0` and `[::]` be bound side by side; no v4-mapped clients.
            socket.set_only_v6(true)?;
        }
        if let Some(size) = shared.options.recv_buffer_size {
            socket.set_recv_buffer_size(size)?;
        }
        if let Some(size) = shared.options.send_buffer_size {
            socket.set_send_buffer_size(size)?;
        }
        pktinfo::enable(&socket, addr.is_ipv6())?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        let socket = UdpSocket::from_std(socket.into())?;
        let local_addr = socket.local_addr()?;
        info!(%local_addr, "listening on UDP");
        Ok(Self {
            shared,
            socket: Rc::new(socket),
            local_addr,
        })
    }

    /// The bound address (with the real port when bound to port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves until this future is dropped. Spawns local tasks, so it must run on the
    /// `LocalRuntime` (ADR-001).
    pub async fn run(self) {
        // One byte more than the cap: a datagram that fills it was too long (the kernel
        // truncated the rest), and rule 1 drops it.
        let mut buf = vec![0; MAX_QUERY_LEN + 1];
        let mut control = pktinfo::control_buffer();
        let mut reply = Vec::new();
        loop {
            match pktinfo::recv(&self.socket, &mut buf, &mut control).await {
                Ok((len, client, arrival)) => {
                    if let Some(packet) = buf.get(..len) {
                        self.on_datagram(packet, client, arrival, &mut reply);
                    }
                }
                Err(error) => {
                    // Per-packet errors must not stop the listener.
                    bump(&self.shared.stats.io_errors);
                    debug!(%error, "UDP receive failed");
                }
            }
        }
    }

    fn on_datagram(
        &self,
        packet: &[u8],
        client: SocketAddr,
        arrival: Option<Arrival>,
        reply: &mut Vec<u8>,
    ) {
        if self.shared.closing.get() {
            return;
        }
        while self.shared.children.borrow_mut().try_join_next().is_some() {}
        let stats = &self.shared.stats;
        bump(&stats.udp_received);
        let allowed = || self.shared.acl.allows(client.ip());
        match admit(packet, reply, stats, allowed, || {
            self.shared
                .rate
                .borrow_mut()
                .as_mut()
                .is_some_and(|r| r.allow(client.ip(), tokio::time::Instant::now().into_std()))
        }) {
            Admission::Drop => trace!(%client, "dropped"),
            // Never wait here: if the socket buffer is full, this reply is dropped.
            Admission::Reply | Admission::Refused => {
                if let Err(error) = pktinfo::try_send(&self.socket, reply, client, arrival) {
                    bump(&stats.io_errors);
                    debug!(%error, %client, "UDP send failed");
                }
            }
            Admission::Handle(query) => {
                trace!(%client, qname = query.qname().as_str(), qtype = query.qtype(), "query");
                let in_flight = &self.shared.udp_in_flight;
                let Some(slot) = Slot::acquire(in_flight, self.shared.options.udp_in_flight) else {
                    bump(&stats.udp_overload);
                    trace!(%client, "in-flight cap reached, dropped");
                    return;
                };
                let task = Task {
                    shared: Rc::clone(&self.shared),
                    socket: Rc::clone(&self.socket),
                    packet: packet.to_vec(),
                    client,
                    arrival,
                    local: arrival.map_or(self.local_addr.ip(), |a| a.ip()),
                };
                self.shared
                    .children
                    .borrow_mut()
                    .spawn_local(task.run(slot));
            }
        }
    }
}

/// One admitted query, owned by its task.
struct Task<H> {
    shared: Rc<Shared<H>>,
    socket: Rc<UdpSocket>,
    packet: Vec<u8>,
    client: SocketAddr,
    arrival: Option<Arrival>,
    local: IpAddr,
}

impl<H: Handler> Task<H> {
    async fn run(self, _slot: Slot) {
        // The receive loop's view borrowed its shared buffer; derive one from our copy.
        // Same bytes, so this succeeds; an `Err` would still just drop the query.
        let Ok(query) = QueryView::parse(&self.packet) else {
            return;
        };
        let req = Request {
            query,
            client: self.client,
            local: self.local,
            protocol: Protocol::Udp,
        };
        let mut out = Vec::new();
        let stats = &self.shared.stats;
        match self.shared.handler.handle(&req, &mut out).await {
            Outcome::Drop => trace!(client = %self.client, "handler dropped the query"),
            Outcome::Reply if out.len() < 12 => bump(&stats.bad_handler_reply),
            Outcome::Reply => {
                if out.len() > udp_limit(&req.query, self.shared.options.max_udp_payload) {
                    write_truncated(&req.query, &mut out);
                    bump(&stats.truncated);
                }
                let sent = pktinfo::send(&self.socket, &out, self.client, self.arrival).await;
                if let Err(error) = sent {
                    bump(&stats.io_errors);
                    debug!(%error, client = %self.client, "UDP send failed");
                }
            }
        }
    }
}

/// The largest UDP reply `query`'s client accepts: 512 bytes without EDNS (RFC 1035
/// §4.2.1), else its advertised size, at least 512 (RFC 6891 §6.2.5) and at most our
/// `max_udp_payload` (itself kept within 512..=4096).
fn udp_limit(query: &QueryView<'_>, max_udp_payload: u16) -> usize {
    let max = max_udp_payload.clamp(512, 4_096);
    let limit = query
        .edns()
        .map_or(512, |e| e.udp_payload_size.clamp(512, max));
    usize::from(limit)
}
