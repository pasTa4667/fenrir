//! DNS over UDP to one upstream (RFC 1035 §4.2.1), with the RFC 5452 defenses.
//!
//! Each exchange opens a new socket bound to port 0, so the OS picks a random ephemeral source
//! port, and `connect()`s it to the server, so the kernel drops datagrams from any other
//! address or port (RFC 5452 §9.1). The query gets a fresh random ID. Together that is about
//! 31 bits an attacker must guess (RFC 5452 §10). Replies that still don't match are counted
//! and ignored; the wait continues until one matches or the deadline passes.

use std::cell::Cell;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use fenrir_dns_wire::{QueryKey, patch_id, response_matches};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};
use tracing::trace;

use crate::{Transport, UpstreamError};

/// Largest UDP response accepted. We never advertise more than 1232 (SPEC-upstream §4), so a
/// bigger datagram is not an answer to us. The receive buffer is one byte longer, so a
/// datagram the kernel had to cut short is recognized and ignored, never passed on.
const MAX_UDP_RESPONSE: usize = 4_096;

/// Sends queries to one server over UDP (SPEC-upstream §3).
#[derive(Debug)]
pub struct UdpTransport {
    server: SocketAddr,
    mismatched: Cell<u64>,
}

impl UdpTransport {
    /// A transport for `server`. Opens no socket until the first exchange.
    pub fn new(server: SocketAddr) -> Self {
        Self {
            server,
            mismatched: Cell::new(0),
        }
    }

    /// The server's address.
    pub fn server(&self) -> SocketAddr {
        self.server
    }

    /// Datagrams ignored so far because they didn't match (wrong ID or question, oversize).
    pub fn mismatched(&self) -> u64 {
        self.mismatched.get()
    }

    async fn attempt(
        &self,
        query: &[u8],
        id: u16,
        key: &QueryKey,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        let any: SocketAddr = match self.server {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let socket = UdpSocket::bind(any).await?;
        socket.connect(self.server).await?;
        socket.send(query).await?;
        loop {
            resp.resize(MAX_UDP_RESPONSE + 1, 0);
            let len = socket.recv(resp).await?;
            resp.truncate(len);
            if len <= MAX_UDP_RESPONSE && response_matches(resp, id, key) {
                return Ok(());
            }
            self.mismatched.set(self.mismatched.get().saturating_add(1));
            trace!(server = %self.server, len, "ignored a non-matching datagram");
        }
    }
}

impl Transport for UdpTransport {
    async fn exchange(
        &self,
        query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        resp.clear();
        // Fresh per attempt, from the thread-local ChaCha12 CSPRNG seeded by the OS.
        let id: u16 = rand::random();
        if !patch_id(query, id) {
            return Err(UpstreamError::Io(io::ErrorKind::InvalidInput));
        }
        let result = match timeout_at(deadline, self.attempt(query, id, key, resp)).await {
            Ok(result) => result,
            Err(_elapsed) => Err(UpstreamError::Timeout),
        };
        if result.is_err() {
            resp.clear();
        }
        result
    }
}
