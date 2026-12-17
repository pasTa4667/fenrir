//! TCP listener: DNS over a stream (RFC 7766).
//!
//! A stream has no message boundaries, so each message is preceded by its length as two
//! bytes, big-endian (RFC 1035 §4.2.2, RFC 7766 §8). One connection carries many queries;
//! they are answered one at a time, in order (SPEC-dns-server §6). Connections cost a socket
//! and buffers each, so their number is capped, and a client that is idle or sends a frame
//! too slowly is disconnected (RFC 7766 §6.2.3). Replies are never truncated: TCP is where a
//! client goes when a UDP reply was too large.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_wire::{Rcode, write_error_response};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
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
        tokio::task::spawn_local(connection.run(stream, slot));
    }
}

/// What to do after one frame.
enum Next {
    /// Send the reply in `out`, then read the next frame.
    Send,
    /// Send the reply in `out`, then close.
    SendAndClose,
    /// Send nothing, read the next frame.
    Skip,
    /// Close the connection.
    Close,
}

struct Connection<H> {
    shared: Rc<Shared<H>>,
    client: SocketAddr,
    local: IpAddr,
    allowed: bool,
}

impl<H: Handler> Connection<H> {
    async fn run(self, mut stream: TcpStream, _slot: Slot) {
        let stats = &self.shared.stats;
        let idle = self.shared.options.tcp_idle_timeout;
        let (mut frame, mut out, mut wire) = (Vec::new(), Vec::new(), Vec::new());
        loop {
            // One deadline from now to the last byte of the next query: it covers idle
            // clients and slow (partial) frames alike.
            let read = read_frame(&mut stream, &mut frame);
            match timeout_at(Instant::now() + idle, read).await {
                Err(_elapsed) => {
                    bump(&stats.tcp_idle_closed);
                    trace!(client = %self.client, "TCP idle timeout");
                    return;
                }
                // EOF (between or inside frames) or a read error: close quietly.
                Ok(Err(_)) => return,
                Ok(Ok(len)) if !(HEADER_LEN..=MAX_QUERY_LEN).contains(&len) => {
                    bump(&stats.short_or_oversize);
                    return;
                }
                Ok(Ok(_)) => {}
            }
            let next = self.answer(&frame, &mut out).await;
            match next {
                Next::Close => return,
                Next::Skip => continue,
                Next::Send | Next::SendAndClose => {}
            }
            let Ok(len) = u16::try_from(out.len()) else {
                return;
            };
            wire.clear();
            wire.extend_from_slice(&len.to_be_bytes());
            wire.extend_from_slice(&out);
            match timeout_at(Instant::now() + idle, stream.write_all(&wire)).await {
                Err(_elapsed) => {
                    bump(&stats.tcp_idle_closed);
                    return;
                }
                Ok(Err(error)) => {
                    bump(&stats.io_errors);
                    debug!(%error, client = %self.client, "TCP write failed");
                    return;
                }
                Ok(Ok(())) if matches!(next, Next::SendAndClose) => return,
                Ok(Ok(())) => {}
            }
        }
    }

    /// Applies the message rules (SPEC-dns-server §4) and asks the handler.
    async fn answer(&self, frame: &[u8], out: &mut Vec<u8>) -> Next {
        let stats = &self.shared.stats;
        let query = match admit(frame, out, stats, || self.allowed) {
            Admission::Drop => return Next::Close,
            Admission::Reply => return Next::Send,
            Admission::Refused => return Next::SendAndClose,
            Admission::Handle(query) => query,
        };
        trace!(client = %self.client, qname = query.qname().as_str(), "TCP query");
        let req = Request {
            query,
            client: self.client,
            local: self.local,
            protocol: Protocol::Tcp,
        };
        match self.shared.handler.handle(&req, out).await {
            Outcome::Drop => Next::Skip,
            Outcome::Reply if out.len() < HEADER_LEN => {
                bump(&stats.bad_handler_reply);
                Next::Skip
            }
            // Too long for the 2-byte length prefix: say SERVFAIL instead.
            Outcome::Reply if out.len() > usize::from(u16::MAX) => {
                match write_error_response(&req.query, Rcode::ServFail, out) {
                    Ok(()) => Next::Send,
                    Err(_) => Next::Skip,
                }
            }
            Outcome::Reply => Next::Send,
        }
    }
}

/// Reads one length-prefixed frame into `frame` and returns its length. A length outside
/// the accepted range is returned without reading the body; the caller closes then.
async fn read_frame(stream: &mut TcpStream, frame: &mut Vec<u8>) -> io::Result<usize> {
    let mut len = [0; 2];
    stream.read_exact(&mut len).await?;
    let len = usize::from(u16::from_be_bytes(len));
    if (HEADER_LEN..=MAX_QUERY_LEN).contains(&len) {
        frame.resize(len, 0);
        stream.read_exact(frame).await?;
    }
    Ok(len)
}
