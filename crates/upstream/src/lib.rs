//! Forwarding: getting an answer from another DNS server, and only a genuine one.
//!
//! A forwarder sends the client's question to an upstream resolver and relays the answer.
//! The danger is *spoofing*: an off-path attacker who guesses a pending query's transaction
//! ID, source port and question can inject a forged answer first (the Kaminsky attack,
//! RFC 5452). Every exchange here therefore uses a fresh random 16-bit ID from a CSPRNG and a
//! fresh socket on an OS-randomized ephemeral port, `connect()`ed to the upstream so the kernel
//! drops datagrams from anyone else (RFC 5452 §§9.1, 10). A reply is accepted only if its ID
//! and question match too; anything else is ignored and the wait goes on until the deadline.
//!
//! [`Transport`] is how bytes travel to one server; [`Resolve`] is how an answer is obtained,
//! and [`Forwarder`] implements it by asking upstreams in turn until one answers or the total
//! deadline passes. The upstream query is built from the [`QueryKey`](fenrir_dns_wire::QueryKey),
//! never copied from the client. Everything runs on one thread
//! (ADR-001): no locks, no `Send` bounds, and every wait has a deadline. The contract is
//! `SPEC-upstream.md`.

// Network data must never be indexed without a bounds check (SPEC.md §8).
#![deny(clippy::indexing_slicing)]

mod coalesce;
mod forwarder;
mod health;
mod resolve;
mod tcp;
mod transport;
mod udp;

pub use coalesce::Coalescing;
pub use forwarder::{Forwarder, ForwarderOptions};
pub use resolve::{Resolve, ResolveError, ResolveMeta, RouteId};
pub use tcp::{Do53Transport, TcpTransport};
pub use transport::{Transport, UpstreamError};
pub use udp::UdpTransport;
