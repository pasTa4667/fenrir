# ADR-003: The response cache stores wire bytes plus TTL offsets

- **Status:** Accepted (M3.1, autonomous M3 run: see `decision-log.md`)
- **Date:** 2026-12-18
- **Milestone:** M3 (cache), M4 (CNAME inspection reads it), M8 (recursor shares it)
- **Spec:** [`SPEC-cache.md`](../../SPEC-cache.md)

## Context

Most queries on a home LAN repeat: the same few hundred names, asked by every device, all
day. A cache answers them locally in microseconds instead of a 20–40 ms upstream round trip.
SPEC §7.1.2 requires a cache hit to make **zero heap allocations**, the Pi Zero 2 W has
512 MB RAM with a 4 MB default cache budget (SPEC §7.3), and SPEC §7.2 already sketches the
design: keep the upstream's reply bytes and the positions of its TTL fields.

What a hit must do (RFC 1035 §3.2.1, RFC 2181 §8): return the stored answer with every TTL
lowered by the time it spent in the cache, the client's ID and question case, and the
client's EDNS view (OPT or none, RFC 6891 §7). The pipeline already does the last two for a
fresh upstream reply (SPEC-pipeline §4).

## Decision

One entry per `QueryKey` (ADR-008), holding:

- the **upstream reply verbatim** (`Box<[u8]>`), OPT included;
- the **offset of every TTL field** (`Box<[u16]>`, all records except OPT, whose "TTL" is
  extended-rcode and flags);
- `inserted_at` (monotonic `Instant`) and a **lifetime** in seconds: the smallest TTL in the
  message, or the SOA negative TTL (RFC 2308 §5), capped by config.

A hit is `out.extend_from_slice(wire)`, then for each offset `ttl = min(orig, lifetime) − age`
written in place, then the pipeline's usual ID/case/OPT fix-up. The bytes are found once, at
insert, by one bounded walk in dns-wire (`walk_reply`).

The **whole message** is the unit: it expires when its shortest TTL does. The budget is in
**bytes**, counting the key, the bookkeeping and the bytes. Eviction started as LRU; the M3.7
bench measured LRU, SIEVE and S3-FIFO, and the cache now uses **SIEVE** (SPEC-cache §6).

## Alternatives considered

| Option | Why not |
|---|---|
| Decode into records (hickory `Message`, or our own RR structs) and re-encode on a hit | Re-encoding allocates and costs far more than a memcpy; it also needs a full encoder in the hot path |
| Per-RRset cache (like unbound/dnsmasq) | Needed by a recursor, not a forwarder: every answer comes as a whole message for one question. M8 can add an RRset cache next to this one |
| Store TTLs as absolute expiry times and rewrite on hit | Same patching work, and the original TTLs are needed anyway |
| Cache after the fix-up (client's ID, OPT stripped) | A second client with or without EDNS would need the original OPT back; storing the raw reply serves both |

## Consequences

- A hit costs a hash lookup, one copy of the reply (~100–500 B), a few 4-byte writes and the
  OPT fix-up's validation walk; no allocation when the caller's buffer is warm.
- A message lives only as long as its shortest record. A long-lived NS in the authority
  section is refreshed with the short A record; the cost is the odd extra upstream query.
- Hits report TTLs no larger than the entry's lifetime, so `max_ttl` caps what clients see
  too (as dnsmasq's `max-cache-ttl` does). The first (fresh) answer passes TTLs unchanged.
- `QueryKey` is stored twice (map key and slot, ≈ 264 B each), which dominates small entries:
  about 4 MB holds 5–6k typical entries. ADR-008 allows a compact key later if measurements
  ask for it.
- CNAME targets (for M4's CNAME inspection) aren't stored yet; that task adds them.
