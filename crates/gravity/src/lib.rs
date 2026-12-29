//! Adlist ingestion with RFC 1035 name bounds and RFC 9110 conditional requests.

mod compile;
pub use compile::{Candidate, compile};
mod download;
mod parse;
pub use download::{Cached, Downloader, is_list_url};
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
    /// HTTP client, transport or TLS failure.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
    /// On-disk source/cache I/O.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Source was not UTF-8.
    #[error(transparent)]
    Utf8(#[from] std::string::FromUtf8Error),
    /// Atomic replacement failed.
    #[error(transparent)]
    Write(#[from] fenrir_blocklist::WriteError),
    /// Unsupported scheme or embedded credentials.
    #[error("invalid adlist URL")]
    Url,
    /// Expected 200 or a usable 304.
    #[error("unexpected adlist HTTP status {0}")]
    Status(u16),
    /// Malformed on-disk validator envelope.
    #[error("invalid adlist cache")]
    Cache,
    /// A process-wide TLS provider lacks the required hybrid/classical key exchanges.
    #[error("TLS provider must support X25519MLKEM768, X25519 and P-256")]
    TlsProvider,
    /// Duplicate source ID or invalid candidate publication path.
    #[error("invalid gravity candidate")]
    Candidate,
    /// The compile worker panicked or was cancelled.
    #[error("gravity worker failed")]
    Worker,
    /// Entry/file compilation failed.
    #[error(transparent)]
    Build(#[from] fenrir_blocklist::BuildError),
    /// Candidate mapping failed validation.
    #[error(transparent)]
    Open(#[from] fenrir_blocklist::OpenError),
}
