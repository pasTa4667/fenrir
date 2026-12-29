//! The [`Transport`] trait: one query to one server, one verified response back.

use std::io;

use fenrir_dns_wire::QueryKey;
use tokio::time::Instant;

/// How bytes travel to one server: UDP, TCP or DoH. One value per
/// server address; cheap to create.
// Single-threaded by design (ADR-001): the futures must not need a `Send` bound, which is
// exactly what this lint warns about.
#[allow(async_fn_in_trait)]
pub trait Transport {
    /// Sends `query`, after overwriting its ID with a fresh random one, and writes the
    /// matching response, verbatim, into `resp` (cleared first, left empty on error).
    /// `key` is the question the response must repeat. Gives up at `deadline`.
    async fn exchange(
        &self,
        query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError>;
}

/// Why an exchange produced no response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpstreamError {
    /// The deadline passed without a matching response.
    #[error("no matching response before the deadline")]
    Timeout,
    /// A socket error, e.g. `ConnectionRefused` from an ICMP port unreachable.
    #[error("socket error: {0}")]
    Io(io::ErrorKind),
    /// The TLS handshake failed: why, for humans. No query was sent.
    #[error("TLS: {0}")]
    Tls(&'static str),
    /// The server sent something that can't be its answer (TCP and DoH).
    #[error("malformed response")]
    Malformed,
}

impl From<io::Error> for UpstreamError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}
