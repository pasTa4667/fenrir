# ADR-008: One shared `QueryKey` for caching and merging identical queries

- **Status:** Accepted
- **Date:** 2026-12-17
- **Milestone:** M1 (dns-wire, upstream), M3 (cache)

## Context

Two components must decide when two DNS questions are "the same":

- **cache:** can a stored answer be reused?
- **upstream merging** (§4.1 of ARCHITECTURE): when two devices ask the same question at
  once, can they share one upstream query?

The first draft keyed the cache on `(qname, qtype, qclass, DO, CD)` but merged queries on
`(qname, qtype, qclass, DO)`. Leaving out CD is a correctness and security bug. A validating
upstream (Quad9) returns SERVFAIL for a domain with broken DNSSEC signatures when CD=0, and
the data when CD=1 (RFC 4035 §3.2.2). If a CD=0 query and a CD=1 query are merged, one client
gets the wrong answer: either data that was supposed to be rejected, which defeats DNSSEC, or a
SERVFAIL it asked to avoid.

## Decision

`dns-wire` defines one key type. `cache` and `upstream` both use it, so the two definitions
of "the same question" can't drift apart again.

```rust
/// What makes two questions "the same" for caching and merging.
/// Built from a QueryView without allocating.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct QueryKey {
    pub qname: NameBuf,          // normalized: lowercase (RFC 4343), no trailing dot
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_ok: bool,         // DO bit, EDNS0 (RFC 3225)
    pub checking_disabled: bool, // CD bit (RFC 4035 §3.2.2)
}
```

- `QueryView::key()` builds it.
- The cache may store the key in a more compact form (ADR-003), but two questions count as
  equal exactly when their `QueryKey`s are equal.

## Consequences

- Merging and caching agree by construction. A test checks that two queries with different
  CD bits are not merged.
- Letter case doesn't matter, because the key is lowercased. If a client randomizes the case
  of its query (0x20) and checks the reply, it is handled when building the reply, not in
  the key.
- **M4 amendment:** keep `QueryKey` as the shared question identity, but coalescing uses
  `(QueryKey, RouteId)` so a route change cannot join an older in-flight question to the
  wrong resolver. The default-route cache still uses QueryKey; non-default routes bypass
  it rather than multiply byte budgets. This also isolates future client-selected routes
  without adding client identity to QueryKey. A future M5 resolver-group reconfiguration
  must invalidate old in-flight generations/cache as appropriate; gravity-only swaps do
  not change the daemon's resolver groups.
