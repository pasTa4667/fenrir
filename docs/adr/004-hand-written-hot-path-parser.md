# ADR-004: Hand-written DNS hot-path parser

- **Status:** Proposed — awaiting Felix's M1.3 review
- **Date:** 2026-12-17
- **Milestone:** M1 (dns-wire); extended in M2–M3

## Context

Fenrir is a networking-learning project. Most forwarding decisions need only the DNS
header, one question and EDNS metadata, not an allocated object tree for every record.
Blocked/local/cache-hit paths must eventually allocate nothing (SPEC §7). Wire input is
hostile: compression cycles, oversized names and truncated record envelopes are common
parser hazards (RFC 1035 §§3.1, 4.1; RFC 9267 §§2–4).

## Decision

Implement bounded, iterative header/question/name parsing and minimal writers in
`dns-wire`, with caller-owned output buffers. Preserve response wire bytes wherever
possible; never relocate opaque RDATA without repairing compression pointers.
[`SPEC-dns-wire.md`](../../SPEC-dns-wire.md) defines signatures, errors, staged EDNS work
and the proposed restricted dotted-name/OPT-removal policies for review.

Use hickory-proto for record types and non-hot-path construction when needed, and as a
dev-only differential oracle initially. Do not use its server/resolver/client crates.

## Alternatives

- **Decode every packet with hickory-proto:** less parser code to maintain, but bypasses
  the learning objective and creates owned structures the forwarding path does not need.
- **Write a complete DNS codec now:** maximizes scope and attack surface before any live
  forwarder exists. Add typed RDATA parsing only when caching/recursion requires it.

## Consequences

We own parser correctness. Every error needs a unit test; differential tests classify
intentional restrictions rather than masking disagreements, and fuzzing checks hostile
bytes. Bounds and pointer-jump limits are mandatory, not performance trade-offs.
Zero-allocation and speed claims require allocation checks/benchmarks, not this design.
The proposed name representation rejects some legal DNS names; accepting arbitrary
binary labels later requires a representation decision before changing code.
