//! Bounded DNS query history (RFC 1035), isolated from request processing.
mod intern;
mod ring;
pub use ring::{Limits, Log, Sink};

/// Collector configuration or durable-write error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A capacity is zero or beyond the supported memory bound.
    #[error("invalid query-log bounds")]
    Limits,
}
