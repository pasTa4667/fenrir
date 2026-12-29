//! Fenrir's daemon: reads the config, wires the DNS server to the upstream forwarder on one
//! single-threaded runtime (ADR-001), and answers queries. The contract is `SPEC-daemon.md`.
//!
//! A *forwarder* answers a client by asking an upstream resolver (here Quad9 by default) and
//! relaying its reply with the client's transaction ID (RFC 1035 §4.1.1); a *sinkhole*
//! answers blocked names itself. This crate is the glue: parsing, sockets, forwarding and
//! the blocking decision live in `fenrir-dns-wire`, `fenrir-dns-server`, `fenrir-upstream`,
//! `fenrir-policy` and `fenrir-pipeline`.

mod blocking;
pub mod config;
mod daemon;
mod edit;
mod manager;
mod service;
pub use manager::Manager;
pub use service::serve;
mod gravity;
mod lists;
mod managed;
pub use gravity::{Update, gravity_update, update_gravity};
pub use managed::{ManagedStartup, managed_policy, open_managed};

pub use blocking::build_policy;
pub use config::Config;
pub use daemon::{Daemon, Resolver, UpstreamTransport};
