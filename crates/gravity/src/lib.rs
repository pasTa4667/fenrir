//! Adlist ingestion with RFC 1035 name bounds and RFC 9110 conditional requests.

mod parse;
pub use parse::{MAX_ENTRIES, MAX_SOURCE_BYTES, Parsed, normalize, parse};

/// Invalid/unsafe inputs never become broader blocking rules.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not a bounded hostname.
    #[error("invalid domain name")]
    Name,
    /// Source, line or entry cap exceeded.
    #[error("adlist resource limit exceeded")]
    Limit,
    /// Non-comment data contained no usable entries.
    #[error("adlist contains no valid entries")]
    EmptyInvalid,
}
