//! DNS over TCP to one upstream (RFC 7766), and the UDP → TCP fallback (RFC 1035 §4.2.1).
//!
//! A UDP reply that didn't fit comes back with TC=1 and no usable answer. The client then
//! asks again over TCP, where a message can be up to 65,535 bytes. Each TCP exchange here is
//! one connection with one query (SPEC-upstream §7); connection reuse comes with DoT (M7).
//! On TCP, a reply that doesn't match isn't a spoof (nobody can inject into the stream
//! without guessing sequence numbers), it's a broken server: `Malformed`, no more waiting.

use std::io;
use std::net::SocketAddr;

use fenrir_dns_wire::{Header, QueryKey, patch_id, response_matches};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

use crate::{Transport, UdpTransport, UpstreamError};

/// Length of the fixed DNS header.
const HEADER_LEN: usize = 12;

/// Sends queries to one server over TCP.
#[derive(Debug)]
pub struct TcpTransport {
    server: SocketAddr,
}

impl TcpTransport {
    /// A transport for `server`. Connects only during an exchange.
    pub fn new(server: SocketAddr) -> Self {
        Self { server }
    }

    async fn attempt(
        &self,
        query: &[u8],
        id: u16,
        key: &QueryKey,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        let mut stream = TcpStream::connect(self.server).await?;
        stream.set_nodelay(true)?;
        let len = u16::try_from(query.len())
            .map_err(|_| UpstreamError::Io(io::ErrorKind::InvalidInput))?;
        // Length prefix and query in one write, so they leave in one segment (RFC 7766 §8).
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(query);
        stream.write_all(&frame).await?;
        let mut len = [0; 2];
        stream.read_exact(&mut len).await?;
        let len = usize::from(u16::from_be_bytes(len));
        if len < HEADER_LEN {
            return Err(UpstreamError::Malformed);
        }
        resp.resize(len, 0);
        stream.read_exact(resp).await?;
        if response_matches(resp, id, key) {
            Ok(())
        } else {
            Err(UpstreamError::Malformed)
        }
    }
}

impl Transport for TcpTransport {
    async fn exchange(
        &self,
        query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        resp.clear();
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

/// Plain DNS on port 53: UDP first, and if the matching reply is truncated (TC=1), the same
/// query over TCP to the same server within the remaining deadline (SPEC-upstream §7).
/// The fallback lives here, so the forwarder needs no special case for it.
#[derive(Debug)]
pub struct Do53Transport {
    udp: UdpTransport,
    tcp: TcpTransport,
}

impl Do53Transport {
    /// UDP and TCP transports for `server`.
    pub fn new(server: SocketAddr) -> Self {
        Self {
            udp: UdpTransport::new(server),
            tcp: TcpTransport::new(server),
        }
    }

    /// The UDP half, e.g. for its `mismatched()` counter.
    pub fn udp(&self) -> &UdpTransport {
        &self.udp
    }
}

impl Transport for Do53Transport {
    async fn exchange(
        &self,
        query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        self.udp.exchange(query, key, deadline, resp).await?;
        if Header::parse(resp).is_ok_and(|h| h.tc) {
            return self.tcp.exchange(query, key, deadline, resp).await;
        }
        Ok(())
    }
}
