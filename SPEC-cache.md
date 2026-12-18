# Module spec: cache (M3)

> **Status: approved under Felix's instruction for the autonomous M3 run (M3.1); review with
> `decision-log.md`.** Package `fenrir-cache`, `crates/cache`.
> Implements SPEC §6 (`cache` row), §7.2; ARCHITECTURE §6; ADR-003, ADR-008.
> Signatures below are contracts, not code to add ahead of its task.

## 1. Scope and invariants

The cache maps a question (`QueryKey`, ADR-008) to the upstream's reply and hands it back,
aged, until it expires. It knows nothing about clients, policy, sockets or clocks: the caller
passes `now`, so every TTL rule is a unit test.

| Task | Adds |
|---|---|
| M3.3 | crate, positive entries, byte budget, LRU, TTL math, stats |
| M3.4 | negative entries (RFC 2308), the "never cached" rules |
| M3.7 | the eviction choice from the bench: SIEVE replaces LRU (§6) |

Invariants:
- Single-threaded (ADR-001): `&mut self`, used through the pipeline's `RefCell`, never borrowed
  across `.await`.
- `get` makes **no allocation** (SPEC §7.1.2) when `out` has the capacity; `insert` makes a
  bounded number (the entry, and map/slab growth).
- The sum of entry costs never exceeds `capacity`.
- Depends only on `dns-wire` (capability map).
- `#![deny(clippy::indexing_slicing)]`: stored replies came from the network.

## 2. Interface

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheOptions {
    pub capacity: usize,        // byte budget (§4); 0 = cache off. Default 4 MiB (SPEC §7.3)
    pub max_ttl: u32,           // cap on a positive entry's lifetime, s. Default 86_400
    pub negative_max_ttl: u32,  // cap on a negative entry's lifetime, s. Default 3_600
}
impl Default for CacheOptions { … }

pub struct Cache { … }
impl Cache {
    pub fn new(options: CacheOptions) -> Self;
    /// Hit: `out` is cleared and holds the stored reply with every TTL aged (§3); `true`.
    /// Miss (absent or expired; an expired entry is removed): `false`, `out` untouched.
    pub fn get(&mut self, key: &QueryKey, now: Instant, out: &mut Vec<u8>) -> bool;
    /// Stores `reply`, the upstream's answer to `key`, if §5 allows it; replaces an
    /// existing entry for `key`. `Err` says why it wasn't stored.
    pub fn insert(&mut self, key: &QueryKey, reply: &[u8], now: Instant) -> Result<(), Skip>;
    pub fn stats(&self) -> CacheStats;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn bytes(&self) -> usize;       // sum of entry costs (§4)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats { pub hits: u64, pub misses: u64, pub expired: u64,
                        pub inserted: u64, pub evicted: u64, pub skipped: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Skip {
    Disabled,        // capacity 0
    TooLarge,        // entry cost > capacity / 8 (§4)
    Malformed,       // walk_reply failed, not a response, opcode ≠ QUERY, QDCOUNT ≠ 1
    Truncated,       // TC=1
    Rcode,           // not NOERROR/NXDOMAIN, or a non-zero extended RCODE
    NoSoa,           // negative answer without an SOA in the authority section
    ZeroTtl,         // lifetime 0
}
```

`now` is `std::time::Instant` (SPEC §8: monotonic). The pipeline takes it from tokio's clock
(`tokio::time::Instant::now().into_std()`), so paused-clock tests can age entries.

## 3. TTL math

At insert, `walk_reply` (SPEC-dns-wire §5c) gives the TTL offsets and:
- `min_ttl`: the smallest TTL of any record except OPT. A TTL with the top bit set counts as
  0 (RFC 2181 §8).
- `soa_minimum`: the MINIMUM field of the first SOA in the authority section.

**Lifetime** (seconds):
- positive (NOERROR with ANCOUNT > 0): `min(min_ttl, max_ttl)`;
- negative (NXDOMAIN, or NOERROR with ANCOUNT 0 = NODATA): `min(min_ttl, soa_minimum,
  negative_max_ttl)`. `min_ttl` already includes the SOA record's own TTL, so this is RFC 2308
  §5's `min(SOA TTL, MINIMUM)` (and any CNAME in front of it).
- 0 → `Skip::ZeroTtl` (RFC 1035 §3.2.1: TTL 0 means "don't cache").

**On a hit**, `age = whole seconds since inserted_at` (`Instant::saturating_duration_since`).
- `age ≥ lifetime` → expired: removed, counted in `expired` and `misses`, `false`.
- Otherwise every TTL field is written as `min(orig, lifetime) − age`, where `orig` is the
  stored value (top bit set → 0). So a client never sees a TTL past the entry's expiry, and
  `max_ttl` caps what it sees (ADR-003). `min(orig, lifetime) − age ≥ 0` always holds, and is
  ≥ 1 for the record that set the lifetime.

Expired entries are removed lazily (on `get`, or by eviction); there is no timer (SPEC §7.1.5).

## 4. Byte budget

`cost(entry) = reply.len() + 2 · ttl_offsets.len() + ENTRY_OVERHEAD`, where
`ENTRY_OVERHEAD = size_of::<Slot>() + size_of::<(QueryKey, u32)>() + 16` (the slab slot, the
map's key/value pair, and an estimate of the map's control bytes and the two boxes' headers).
It counts what the entry makes the process hold, approximately; the stored key dominates for
small replies (ADR-003).

- Insert evicts (§6) until `bytes() + cost ≤ capacity`.
- An entry with `cost > capacity / 8` is `Skip::TooLarge`: one large TXT or DNSKEY answer
  must not flush an eighth of the cache. (4 MiB → 512 KiB, above any DNS message.)
- Capacity 0 → every insert is `Skip::Disabled`, every get a miss; nothing is allocated.

## 5. What is cached

| Reply | Cached? |
|---|---|
| `walk_reply` fails, QR=0, opcode ≠ 0, QDCOUNT ≠ 1, another question than the key's | no: `Malformed` |
| TC=1 | no: `Truncated` (the transport already retried over TCP) |
| RCODE NOERROR, ANCOUNT > 0 | yes, positive |
| RCODE NOERROR, ANCOUNT 0 (NODATA, or a referral) | negative, only with an SOA in authority |
| RCODE NXDOMAIN | negative, only with an SOA in authority (RFC 2308 §5) |
| SERVFAIL, REFUSED, FORMERR, NOTIMP, any other RCODE, extended RCODE ≠ 0 | no: `Rcode` |
| negative without SOA | no: `NoSoa` |

SERVFAIL isn't cached (RFC 2308 §7.1 allows up to 5 min; RFC 9520 asks resolvers to remember
failures for ≥ 1 s). A forwarder's SERVFAIL usually means "upstream busy, try again", and
coalescing already folds the burst of identical retries into one upstream query.

The cache also checks that `reply`'s question is `key`'s (name ignoring case, type, class;
`response_matches`), else `Malformed`. The transport already matched it (SPEC-upstream §3),
but a wrong entry would be served to every later asker, so the cache doesn't rely on it.

## 6. Eviction: SIEVE (M3.3 built LRU; M3.7 measured and chose)

Entries live in a slab (`Vec<Option<Slot>>` + free list) linked in insertion order by index;
a `HashMap<QueryKey, u32>` (std SipHash with a random key: names come from clients) finds them.

**SIEVE** (Zhang et al., NSDI '24): a hit sets the entry's `visited` bit; an insert goes to the
head. To evict, the *hand* walks from where it stopped (initially the tail, the oldest entry)
toward newer entries, wrapping to the tail, clearing each `visited` bit it passes, and evicts
the first entry whose bit was already clear. The hand stays there for the next eviction. An
entry the hand is on when it's removed for another reason (expiry, replacement) moves the hand
to the next newer entry. Expired entries aren't searched for: they leave on their next `get`
or when the hand reaches them.

Why (`bench/results/2026-12-18-M3.md`): on Zipf traces with one-hit wonders and a scan, SIEVE's
hit ratio is 6–9 points above LRU's and within 1.3 of S3-FIFO's, at the lowest cost per request
(16.9 ms vs LRU 22.9 ms vs S3-FIFO 27.7 ms for 400k requests). S3-FIFO's small gain doesn't pay
for its three queues and ghost table.

`contains(&key) -> bool` (M3.7) checks for an entry without counting a hit or setting its bit
(tests, M5 stats).

## 7. Tests

- Unit (`cargo test -p fenrir-cache`), clock injected:
  - hit/miss; a hit's bytes equal the reply except aged TTLs; `out` cleared first;
  - aging: 0 s, 1 s, `lifetime − 1` s, `lifetime` s (expired, removed); `min(orig, lifetime)`
    with a clamped `max_ttl`; a top-bit TTL;
  - budget: never exceeded over a random insert sequence; SIEVE order; `TooLarge`; capacity 0;
  - replacing a key; DO and CD give separate entries (ADR-008);
  - every row of §5 (M3.4).
- Allocation: `crates/pipeline/tests/alloc.rs` (M3.6).
- Bench: `benches/eviction.rs` (M3.7), `benches/hit.rs` (M3.8).

## 8. Decisions (M3.1)

1. Whole-message entries with TTL offsets (ADR-003); lifetime = the smallest TTL.
2. Byte budget with a per-entry cap of `capacity / 8`; the key and bookkeeping are counted.
3. Hits cap TTLs at the entry's lifetime (`min(orig, lifetime) − age`).
4. Negative caching only with an SOA; SERVFAIL never cached.
5. Defaults: 4 MiB, `max_ttl` 1 day, `negative_max_ttl` 1 hour (RFC 2308 §5 suggests 1–3 h).
6. No serve-stale (RFC 8767; FTL's `dns.cache.optimizer`) and no prefetch in M3: both are
   optional later (ARCHITECTURE §6).
7. Clock injected as `std::time::Instant`; no tokio dependency.

## M4 integration

The default route retains this shared byte budget. Conditional routes deliberately bypass
it, preventing cross-route stale answers without multiplying cache budgets. Raw CNAME
answers remain client-independent; the pipeline re-inspects relevant targets from cached
wire bytes with bounded stack metadata on every hit. No expanded-name sidecar is stored.
