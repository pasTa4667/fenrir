//! TCP listener: DNS over a stream (RFC 7766).
//!
//! A stream has no message boundaries, so each message is preceded by its length as two
//! bytes, big-endian (RFC 1035 §4.2.2, RFC 7766 §8). One connection carries many queries,
//! and a client may send the next before the last is answered ("pipelining"). They are
//! handled concurrently, up to a per-connection cap, and each reply goes out as soon as it is
//! ready, possibly out of order: clients match replies by ID (RFC 7766 §6.2.1.1). Without
//! that, one slow upstream answer would hold up every query behind it on the connection
//! (head-of-line blocking). Connections cost a socket
//! and buffers each, so their number is capped, and a client that is idle or sends a frame
//! too slowly is disconnected (RFC 7766 §6.2.3). Replies are never truncated: TCP is where a
//! client goes when a UDP reply was too large.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_wire::{QueryView, Rcode, write_error_response};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout_at};
use tracing::{debug, info, trace};

use crate::admit::{Admission, admit};
use crate::stats::bump;
use crate::{Handler, MAX_QUERY_LEN, Outcome, Protocol, Request, Shared, Slot};

/// Length of the fixed DNS header.
const HEADER_LEN: usize = 12;
/// Pending connections the kernel queues before `accept`.
const BACKLOG: i32 = 128;
/// Pause after a failed `accept` (e.g. out of file descriptors), so it can't spin the thread.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// A bound, listening TCP socket, ready to [`run`](Self::run).
pub struct TcpListener<H> {
    shared: Rc<Shared<H>>,
    listener: tokio::net::TcpListener,
    local_addr: SocketAddr,
}

impl<H: Handler + 'static> TcpListener<H> {
    pub(crate) fn bind(shared: Rc<Shared<H>>, addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        // Restart without waiting for old connections' TIME_WAIT to expire.
        socket.set_reuse_address(true)?;
        if addr.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        socket.listen(BACKLOG)?;
        let listener = tokio::net::TcpListener::from_std(socket.into())?;
        let local_addr = listener.local_addr()?;
        info!(%local_addr, "listening on TCP");
        Ok(Self {
            shared,
            listener,
            local_addr,
        })
    }

    /// The bound address (with the real port when bound to port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Accepts connections until this future is dropped. Each runs in its own local task.
    pub async fn run(self) {
        loop {
            match self.listener.accept().await {
                Ok((stream, client)) => self.on_accept(stream, client),
                Err(error) => {
                    bump(&self.shared.stats.io_errors);
                    debug!(%error, "TCP accept failed");
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                }
            }
        }
    }

    fn on_accept(&self, stream: TcpStream, client: SocketAddr) {
        let shared = &self.shared;
        if shared.closing.get() {
            return;
        }
        while shared.children.borrow_mut().try_join_next().is_some() {}
        let cap = shared.options.tcp_connections;
        let Some(slot) = Slot::acquire(&shared.tcp_connections, cap) else {
            // Dropping the stream closes it.
            bump(&shared.stats.tcp_rejected);
            trace!(%client, "TCP connection cap reached, closed");
            return;
        };
        bump(&shared.stats.tcp_accepted);
        // Prefix and reply go out in one write; don't let Nagle hold it back.
        let _ = stream.set_nodelay(true);
        // An accepted stream's local address is the address the client connected to.
        let local = stream.local_addr().map_or(self.local_addr.ip(), |a| a.ip());
        // A connection's client can't change: ask the ACL once (SPEC-dns-server §8).
        let allowed = shared.acl.allows(client.ip());
        let connection = Connection {
            shared: Rc::clone(shared),
            client,
            local,
            allowed,
        };
        shared
            .children
            .borrow_mut()
            .spawn_local(connection.run(stream, slot));
    }
}

/// Bytes of unread input a connection buffers: one whole frame and its length prefix.
/// Reading stops while a complete frame waits, so the buffer never needs more.
const READ_BUF_LEN: usize = 2 + MAX_QUERY_LEN;

/// What one admitted frame needs.
enum Step {
    /// Close the connection (§4 rules 1–2), cancelling queries in flight.
    Close,
    /// Write the server-generated reply in `out`; then close if `close`.
    Write { close: bool },
    /// Run the query in `frame` through the handler, as its own task.
    Handle,
}

struct Connection<H> {
    shared: Rc<Shared<H>>,
    client: SocketAddr,
    local: IpAddr,
    allowed: bool,
}

impl<H: Handler + 'static> Connection<H> {
    async fn run(self, mut stream: TcpStream, _slot: Slot) {
        let stats = &self.shared.stats;
        let idle = self.shared.options.tcp_idle_timeout;
        let cap = self.shared.options.tcp_queries_per_connection.max(1);
        let mut reader = FrameReader::new();
        // Queries in flight. Dropping the set (any `return`) aborts them.
        let mut tasks: JoinSet<Option<Vec<u8>>> = JoinSet::new();
        let (mut frame, mut out, mut wire) = (Vec::new(), Vec::new(), Vec::new());
        let mut eof = false;
        // Only runs while nothing is in flight: covers idle clients and slow partial frames.
        let mut idle_deadline = Instant::now() + idle;
        loop {
            if tasks.len() < cap {
                match reader.take_frame(&mut frame) {
                    Err(()) => {
                        bump(&stats.short_or_oversize);
                        return;
                    }
                    Ok(true) => {
                        idle_deadline = Instant::now() + idle;
                        match self.admit(&frame, &mut out) {
                            Step::Close => return,
                            Step::Write { close } => {
                                if !self.write(&mut stream, &mut wire, &out).await || close {
                                    return;
                                }
                            }
                            Step::Handle => {
                                let packet = std::mem::take(&mut frame);
                                tasks.spawn_local(handle(
                                    Rc::clone(&self.shared),
                                    packet,
                                    self.client,
                                    self.local,
                                ));
                            }
                        }
                        continue;
                    }
                    Ok(false) => {}
                }
            }
            if eof && tasks.is_empty() {
                return;
            }
            // Every branch is cancel-safe: `fill` keeps partial frames in `reader`.
            tokio::select! {
                read = reader.fill(&mut stream), if !eof && tasks.len() < cap => match read {
                    // EOF (also inside a frame): no more queries, but finish those in flight.
                    Ok(0) => eof = true,
                    Ok(_) => {}
                    Err(_) => return,
                },
                Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                    idle_deadline = Instant::now() + idle;
                    if let Ok(Some(reply)) = joined
                        && !self.write(&mut stream, &mut wire, &reply).await
                    {
                        return;
                    }
                }
                () = sleep_until(idle_deadline), if tasks.is_empty() => {
                    bump(&stats.tcp_idle_closed);
                    trace!(client = %self.client, "TCP idle timeout");
                    return;
                }
                else => return,
            }
        }
    }

    /// Applies the message rules (SPEC-dns-server §4) to one frame.
    fn admit(&self, frame: &[u8], out: &mut Vec<u8>) -> Step {
        match admit(
            frame,
            out,
            &self.shared.stats,
            || self.allowed,
            || {
                self.shared
                    .rate
                    .borrow_mut()
                    .as_mut()
                    .is_some_and(|r| r.allow(self.client.ip(), Instant::now().into_std()))
            },
        ) {
            Admission::Drop => Step::Close,
            Admission::Reply => Step::Write { close: false },
            Admission::Refused => Step::Write { close: true },
            Admission::Handle(_) => Step::Handle,
        }
    }

    /// Writes one length-prefixed reply in a single `write_all`, so frames never interleave
    /// (one writer) and prefix and body share a segment. `false`: close the connection.
    async fn write(&self, stream: &mut TcpStream, wire: &mut Vec<u8>, reply: &[u8]) -> bool {
        let stats = &self.shared.stats;
        let Ok(len) = u16::try_from(reply.len()) else {
            return false;
        };
        wire.clear();
        wire.extend_from_slice(&len.to_be_bytes());
        wire.extend_from_slice(reply);
        let deadline = Instant::now() + self.shared.options.tcp_idle_timeout;
        match timeout_at(deadline, stream.write_all(wire)).await {
            Err(_elapsed) => {
                bump(&stats.tcp_idle_closed);
                false
            }
            Ok(Err(error)) => {
                bump(&stats.io_errors);
                debug!(%error, client = %self.client, "TCP write failed");
                false
            }
            Ok(Ok(())) => true,
        }
    }
}

/// One query's task: asks the handler and returns the reply to send, if any.
async fn handle<H: Handler>(
    shared: Rc<Shared<H>>,
    packet: Vec<u8>,
    client: SocketAddr,
    local: IpAddr,
) -> Option<Vec<u8>> {
    // Same bytes `admit` accepted, so this can't fail; an `Err` is still just no reply.
    let query = QueryView::parse(&packet).ok()?;
    trace!(%client, qname = query.qname().as_str(), "TCP query");
    let req = Request {
        query,
        client,
        local,
        protocol: Protocol::Tcp,
    };
    let mut out = Vec::new();
    match shared.handler.handle(&req, &mut out).await {
        // Nothing for this query; the connection stays open.
        Outcome::Drop => None,
        Outcome::Reply if out.len() < HEADER_LEN => {
            bump(&shared.stats.bad_handler_reply);
            None
        }
        // Too long for the 2-byte length prefix: say SERVFAIL instead.
        Outcome::Reply if out.len() > usize::from(u16::MAX) => {
            write_error_response(&req.query, Rcode::ServFail, &mut out).ok()?;
            Some(out)
        }
        Outcome::Reply => Some(out),
    }
}

/// Reassembles length-prefixed frames (RFC 7766 §8) from a stream in a fixed buffer.
struct FrameReader {
    buf: Vec<u8>,
    filled: usize,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            buf: vec![0; READ_BUF_LEN],
            filled: 0,
        }
    }

    /// Moves the next complete frame into `frame` (`Ok(true)`), or reports that more input
    /// is needed (`Ok(false)`). `Err` for a length outside 12..=4096 (§4 rule 1).
    fn take_frame(&mut self, frame: &mut Vec<u8>) -> Result<bool, ()> {
        let Some(&[hi, lo]) = self.buf.get(..2).filter(|_| self.filled >= 2) else {
            return Ok(false);
        };
        let len = usize::from(u16::from_be_bytes([hi, lo]));
        if !(HEADER_LEN..=MAX_QUERY_LEN).contains(&len) {
            return Err(());
        }
        let Some(body) = self.buf.get(2..2 + len).filter(|_| self.filled >= 2 + len) else {
            return Ok(false);
        };
        frame.clear();
        frame.extend_from_slice(body);
        self.buf.copy_within(2 + len..self.filled, 0);
        self.filled -= 2 + len;
        Ok(true)
    }

    /// Reads whatever the stream has into the free space; `Ok(0)` is EOF. Cancel-safe.
    /// Only called after `take_frame` returned `Ok(false)`, so there is always free space.
    async fn fill(&mut self, stream: &mut TcpStream) -> io::Result<usize> {
        let free = self.buf.get_mut(self.filled..).unwrap_or_default();
        let n = stream.read(free).await?;
        self.filled += n;
        Ok(n)
    }
}
