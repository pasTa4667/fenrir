//! SQLite WAL storage, isolated from the DNS runtime (SPEC-store).
//! DNS history records RFC 1035 questions; SQL is never executed per query.

mod entities;
mod history;
pub use history::{HistoryRow, is_blocked, read_history, search_history};
mod managed;
mod schema;
mod writer;
pub use entities::{Adlist, Client, Domain, Group, LocalRecord, Managed, Route};
pub use managed::read_managed;
pub use schema::Database;
pub use writer::{Pending, Writer, WriterHandle};

/// Storage failures, never panics on disk or managed input.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// File/directory operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// SQLite rejected an operation.
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    /// A newer program owns this database version.
    #[error("unsupported database version {0}")]
    Version(u32),
    /// Nonempty unversioned or incomplete schema; never repair destructively.
    #[error("incompatible database schema")]
    Schema,
    /// A managed entity violates a group reference or structural limit.
    #[error("invalid managed state")]
    Invalid,
    /// A bounded writer queue has no room.
    #[error("store queue full")]
    Full,
    /// The writer exited or its reply channel closed.
    #[error("store writer closed")]
    Closed,
    /// The writer panicked; never report pending work as durable.
    #[error("store writer panicked")]
    WriterPanic,
}
