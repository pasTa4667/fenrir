//! DNS over HTTPS to an upstream resolver (RFC 8484): every query is an HTTP/2 request inside TLS.
//!
//! Plain DNS shows every name to whoever sits between Fenrir and the resolver, and lets them forge
//! answers. TLS prevents both, if the certificate is checked: a server that can't prove its name
//! gets no query (the "strict" profile of RFC 8310). There is no fallback to plaintext.
//!
//! The contract is `SPEC-encrypted-upstream.md`; the decisions are in ADR-010.

// Network data must never be indexed without a bounds check (SPEC.md §8).
#![deny(clippy::indexing_slicing)]

mod doh;
mod tls;

pub use doh::{DohTransport, is_doh_url};
pub use tls::tls_provider;

/// Why a DoH client can't be set up. Failed exchanges are `UpstreamError`s.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not an `https://` URL that [`is_doh_url`] accepts.
    #[error("invalid DoH URL")]
    Url,
    /// A process-wide TLS provider lacks the required hybrid/classical key exchanges (ADR-006).
    #[error("TLS provider must support X25519MLKEM768, X25519 and P-256")]
    TlsProvider,
    /// Usually a minimal Linux without any trusted certificates.
    #[error("can't set up TLS; are the system's certificates installed (package ca-certificates)?")]
    Client(#[source] reqwest::Error),
}
