//! SQLite WAL storage, isolated from the DNS runtime (SPEC-store).
//! DNS history records RFC 1035 questions; SQL is never executed per query.

mod entities;
mod managed;
mod schema;
pub use entities::{Adlist, Client, Domain, Group, LocalRecord, Managed, Route};
pub use managed::read_managed;
pub use schema::Database;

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
}
