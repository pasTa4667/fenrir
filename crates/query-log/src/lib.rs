//! Bounded DNS query history (RFC 1035), isolated from request processing.
mod flush;
mod intern;
mod ring;
mod stats;
pub use flush::Read;
pub use ring::{Limits, Log, Sink};
pub use stats::{HeavyHitters, Stats, is_blocked};

/// Collector configuration or durable-write error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A capacity is zero or beyond the supported memory bound.
    #[error("invalid query-log bounds")]
    Limits,
    /// Store rejected an operation; bounded retry state is retained during serving.
    #[error(transparent)]
    Store(#[from] fenrir_store::Error),
    /// Writer reply channel closed without acknowledging a transaction.
    #[error("query-log writer reply closed")]
    Closed,
}
