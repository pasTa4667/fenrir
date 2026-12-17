//! Fenrir's daemon: reads the config, wires the DNS server to the upstream forwarder on one
//! single-threaded runtime (ADR-001), and answers queries. The contract is `SPEC-daemon.md`.
//!
//! A *forwarder* answers a client by asking an upstream resolver (here Quad9 by default) and
//! relaying its reply with the client's transaction ID (RFC 1035 §4.1.1). This crate is the
//! glue: parsing, matching and sockets live in `fenrir-dns-wire`, `fenrir-dns-server` and
//! `fenrir-upstream`.

pub mod config;
mod daemon;
mod handler;

pub use config::Config;
pub use daemon::{Daemon, Resolver, UpstreamTransport, serve};
pub use handler::ForwardHandler;
