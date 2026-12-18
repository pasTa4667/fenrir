//! Bounded DNS query history (RFC 1035), isolated from request processing.
mod intern;
mod ring;
mod stats;
pub use ring::{Limits, Log, Sink};
pub use stats::{HeavyHitters, Stats};

/// Collector configuration or durable-write error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A capacity is zero or beyond the supported memory bound.
    #[error("invalid query-log bounds")]
    Limits,
}
