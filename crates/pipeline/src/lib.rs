//! The hot path: what happens to a well-formed query between the server and the reply.
//!
//! A Pi-hole-style sinkhole first asks its policy whether the name is blocked. A blocked
//! query is answered right here, from the policy's blocking mode (`0.0.0.0`, NXDOMAIN, …),
//! without any network traffic. Everything else goes to the resolver (the upstream
//! forwarder), whose reply is made the client's: its transaction ID (RFC 1035 §4.1.1), its
//! question's letter case (RFC 4343 §4.1) and an OPT record only if the client sent one
//! (RFC 6891 §7). Every query then produces one [`QueryEvent`] for the query log.
//!
//! The policy is an immutable snapshot behind an `ArcSwap`: loading it per query takes no
//! lock, and a new snapshot (a gravity update) applies to the next query. The contract is
//! `SPEC-pipeline.md`.
//!
//! Forwarded answers are cached (SPEC-pipeline §3a): a repeated question is answered from the
//! stored reply with its TTLs aged (RFC 1035 §3.2.1, RFC 2308), after the same fix-up. Policy
//! runs first, so a name that becomes blocked is blocked at once, cached or not. Local records
//! and CNAME inspection join in M4.

mod event;
mod pipeline;

pub use event::{NoopSink, QueryEvent, QueryEventSink, Status};
pub use pipeline::Pipeline;
