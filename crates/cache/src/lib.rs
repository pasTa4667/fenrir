//! The response cache: answers repeated questions without asking upstream again.
//!
//! Every DNS record says how long it may be kept: its TTL, in seconds (RFC 1035 §3.2.1).
//! A forwarder that keeps an upstream reply can answer the same question again until the
//! reply's shortest TTL runs out, in microseconds instead of a 20–40 ms round trip. Each time
//! it does, every TTL in the reply must be lowered by the time the reply spent in the cache,
//! so a client never keeps a record longer than its owner allowed.
//!
//! This cache keeps the reply **as wire bytes** plus the offset of every TTL field (ADR-003):
//! a hit is one copy into the caller's buffer and a few 4-byte writes, with no allocation
//! (SPEC §7.1.2). Entries are keyed by `QueryKey` (ADR-008), the same definition of "the same
//! question" the upstream uses to merge identical queries, so a CD=1 answer never serves a
//! CD=0 client. Memory is bounded by a byte budget; when it is full, SIEVE picks what goes:
//! entries leave in insertion order, except that one hit since the eviction hand last passed
//! buys an entry another round. It beat LRU's hit ratio by 6–9 points on DNS-like traces
//! (`benches/eviction.rs`), and a hit only sets a bit instead of relinking a list.
//!
//! The caller passes the time, so every TTL rule is testable without a clock. The contract is
//! `SPEC-cache.md`.

// Stored replies came from the network: never index without a bounds check.
#![deny(clippy::indexing_slicing)]

mod cache;
mod rules;

pub use cache::{Cache, CacheOptions, CacheStats};
pub use rules::Skip;
