//! The compiled blocklist ("gravity"): which adlists contain a domain name?
//!
//! A Pi-hole-style sinkhole checks every DNS query against the union of its adlists, often a
//! million domains. Keeping them as strings costs 60–80 MB, more than the whole memory budget
//! of a Pi Zero (SPEC §7.3). This crate stores them as a file, `gravity.bin` (ADR-002):
//!
//! - **Hashes instead of names.** Each name becomes a 64-bit xxh3 hash: 8 bytes instead of a
//!   heap string. Two different names collide with probability 2⁻⁶⁴, so a query is wrongly
//!   matched with probability ≈ N / 2⁶⁴ (5·10⁻¹⁴ for N = 1M).
//! - **Sorted struct-of-arrays.** All hashes sit in one sorted `u64` array, and a parallel
//!   `u16` array says which *set of adlists* each entry came from. A lookup is a binary
//!   search over contiguous memory: ~20 steps for 1M entries, the first few always in CPU cache.
//! - **Two kinds of entry.** A plain domain matches only itself. An ABP entry `||example.com^`
//!   matches the domain and every subdomain (as Pi-hole FTL does, D1 §2). The two kinds are
//!   hashed with different seeds into the same array, and a lookup tries every suffix of the
//!   name only if the file has any suffix entries at all.
//! - **Memory-mapped.** The file is mapped read-only, not read: startup is a header check,
//!   and the kernel may drop cold pages under memory pressure and reload them from disk.
//!   Mapping is the project's only `unsafe` (SPEC §8); the argument is in `SPEC-blocklist.md` §6.
//!
//! The crate knows nothing about allow vs block lists, groups or DNS: it returns the set of
//! adlists that contain a name, and `policy` decides what that means (ADR-002, A4 option c).
//! The format and API contract is `SPEC-blocklist.md`.

// The file is untrusted input (it may be corrupt): never index without a bounds check.
#![deny(clippy::indexing_slicing)]

mod build;
mod format;
mod read;
mod set;

pub use build::{BlocklistBuilder, BuildError, EntryKind, WriteError, write_atomic};
pub use read::{Blocklist, OpenError};
pub use set::{AdlistId, AdlistSet, MAX_ADLISTS};

/// Most distinct adlist sets one file can hold: set ids are `u16`.
pub const MAX_SETS: usize = 1 << 16;
