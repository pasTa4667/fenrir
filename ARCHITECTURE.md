# Fenrir — Architecture

> Companion to [`SPEC.md`](SPEC.md). Status: **approved v1** (2026-12-17). ADRs marked
> "proposed" in §10 are decided in the milestone listed there.
> Diagrams are Mermaid. They render on GitHub, in VS Code (Markdown Preview Mermaid
> Support), and in most Markdown viewers. An interactive version is in
> [`docs/architecture.html`](docs/architecture.html).

---

## 1. System context: what Fenrir talks to

```mermaid
flowchart LR
    subgraph LAN["Home network"]
        dev["📱💻 Devices<br/>(phones, laptops, TVs)"]
        router["Router<br/>(fritz.box)"]
        cli["fenrir CLI<br/>(on the Pi, or over SSH)"]
    end

    subgraph PI["Raspberry Pi"]
        fenrir["<b>fenrir</b><br/>single static binary"]
        disk[("/var/lib/fenrir<br/>fenrir.db · queries.db<br/>gravity.bin · lists/")]
    end

    subgraph NET["Internet"]
        up["Upstream resolvers<br/>Quad9 / Cloudflare"]
        roots["Root → TLD → authoritative<br/>name servers"]
        lists["Adlist hosts<br/>(GitHub raw, …)"]
    end

    dev -- "DNS :53 UDP/TCP" --> fenrir
    dev -- "DHCP :67 (M6)" --> fenrir
    cli -- "HTTP JSON :8053" --> fenrir
    fenrir -- "conditional forwarding<br/>*.fritz.box, 192.168.x PTR" --> router
    fenrir -- "UDP/TCP :53 · DoH :443" --> up
    fenrir -. "recursive mode (M8)" .-> roots
    fenrir -- "HTTPS (gravity update)" --> lists
    fenrir --- disk
```

---

## 2. Crate map: who depends on whom

Arrows point **from user to dependency**, and Cargo enforces them. The pipeline never
depends on `recursor` or `dnssec` directly. It is generic over `R: Resolve`, and the daemon
decides what goes behind that trait.

```mermaid
flowchart BT
    wire["dns-wire<br/><i>zero-copy parse · synth · patch</i>"]
    blocklist["blocklist<br/><i>mmap hash set</i>"]
    store["store<br/><i>SQLite</i>"]

    server["dns-server<br/><i>UDP/TCP · ACL · rate limit</i>"] --> wire
    upstream["upstream<br/><i>Transport + Resolve traits<br/>forwarder</i>"] --> wire
    cache["cache<br/><i>wire-format, TTL-aware</i>"] --> wire
    policy["policy<br/><i>decision snapshot</i>"] --> blocklist
    policy --> wire
    querylog["query-log<br/><i>ring · counters · top-N</i>"] --> store
    gravity["gravity<br/><i>download · compile</i>"] --> blocklist
    gravity --> store
    gravity -- "TLS provider" --> enc

    pipeline["pipeline<br/><i>hot path</i>"] --> wire
    pipeline --> policy
    pipeline --> cache
    pipeline --> upstream
    pipeline -- "Handler trait" --> server
    querylog -- "implements QueryEventSink" --> pipeline

    enc["encrypted-upstream<br/><i>DoH</i>"] --> upstream
    recursor["recursor<br/><i>impl Resolve</i>"] --> upstream
    recursor --> cache
    dnssec["dnssec<br/><i>Resolve decorator</i>"] --> upstream
    dnssec --> cache
    dhcp["dhcp<br/><i>DHCPv4</i>"] --> store
    api["api<br/><i>axum</i>"] --> store

    fenrir["<b>fenrir</b> binary<br/>daemon + cli"] --> server
    fenrir --> pipeline
    fenrir --> api
    fenrir --> dhcp
    fenrir --> enc
    fenrir --> recursor
    fenrir --> dnssec

    classDef core fill:#1f6feb22,stroke:#1f6feb
    classDef later fill:#8250df22,stroke:#8250df,stroke-dasharray:4 3
    class wire,server,upstream,cache,blocklist,policy,pipeline core
    class dhcp,enc,recursor,dnssec later
```

Blue: core hot path (M1–M3). Dashed purple: later milestones (M6–M9).

---

## 3. Runtime view: threads, tasks, and how they talk

The main design decision (**[ADR-001](docs/adr/001-single-thread-runtime.md)**):
**one OS thread runs all networking**, on a tokio `LocalRuntime` (the `current_thread`
scheduler with `spawn_local` built in). State that only the hot path touches
(cache, in-flight map, rate-limit buckets) is a plain `Rc<RefCell<…>>`, with no locks or
atomics. Other threads exist only for work that would block the runtime thread.

```mermaid
flowchart TB
    subgraph RT["🧵 Thread 1 · tokio LocalRuntime, current_thread (all networking)"]
        direction TB
        udp["UDP listener tasks<br/>(one per bound address)"]
        tcp["TCP acceptor<br/>+ one task per connection"]
        pipe["pipeline::handle()"]
        cache[("cache<br/>Rc&lt;RefCell&gt;")]
        upstream["upstream<br/>socket pool · in-flight map"]
        ql["query-log task<br/>ring buffer · counters · top-N"]
        api["axum API"]
        dhcp["dhcp task"]
        sched["gravity scheduler<br/>+ async downloads"]
    end

    subgraph DB["🧵 Thread 2 · store writer"]
        writer["SQLite writer<br/>(WAL, batched tx)"]
    end

    subgraph BP["🧵 Blocking pool (max 2 threads)"]
        compile["gravity compile<br/>(parse · hash · sort)"]
        reads["API read queries<br/>(read-only conns)"]
    end

    snap{{"ArcSwap&lt;PolicySnapshot&gt;<br/>lock-free, read per query"}}
    file[("gravity.bin<br/>mmap, read-only")]

    udp --> pipe
    tcp --> pipe
    pipe <--> cache
    pipe <--> upstream
    pipe -- "load()" --> snap
    snap -. "Arc&lt;Blocklist&gt;" .-> file
    pipe -- "preallocated local queue + Notify<br/>drop on full" --> ql
    ql -- "batch every 60 s<br/>std mpsc" --> writer
    api -- "commands" --> writer
    api -- "spawn_blocking" --> reads
    api -- "query ring/stats" --> ql
    sched -- "spawn_blocking" --> compile
    compile -- "atomic rename" --> file
    sched -- "build + store()" --> snap
    dhcp -- "leases" --> writer
    dhcp -- "hostname changes → rebuild" --> snap
```

### 3.1 State ownership rules

| State | Owner | Shared via | Who writes |
|---|---|---|---|
| `PolicySnapshot` (lists, regex, groups, clients, local records, routes, `Arc<Blocklist>`) | daemon's manager task (M5, SPEC-daemon §13.1) | `ArcSwap` (readers never block) | manager rebuilds it on list/config/gravity/lease change |
| Managed state, resolver table | manager task | requests over one bounded channel | manager only |
| Response cache | runtime thread | `Rc<RefCell>` | pipeline only |
| In-flight upstream queries | upstream | runtime-local map | upstream only |
| Rate-limit buckets | dns-server | runtime-local | dns-server only |
| Allowed client subnets (ADR-007) | dns-server | runtime-local | dns-server: at startup, and lazily on an unknown source (≤ once per 10 s) |
| Query ring, counters, top-N | query-log task | mpsc in, request/reply out | query-log only |
| SQLite (`fenrir.db`, `queries.db`) | store writer thread | command channel. Read-only connections for API reads | store only |
| `gravity.bin` | filesystem | read-only mmap | gravity, via write-tmp → fsync → rename |

**Rules:**
- No `Mutex` on the hot path.
- No `.await` while a `RefCell` borrow is held (clippy `await_holding_refcell_ref` = deny).
- Threads communicate **only** through channels and `ArcSwap`.

**Why this is fast:**
- A home network's load fits on one core with a lot of headroom.
- Single-threaded means no lock contention, no atomic reference counting on the hot path, and cache-friendly data.
- If benchmarks ever show the need, scale-out is N copies of Thread 1, each with its own `SO_REUSEPORT` socket and its own cache (shared-nothing). This needs no redesign.

---

## 4. Query lifecycle

```mermaid
flowchart TD
    rx["UDP datagram / TCP frame"] --> acl{"ACL: source in a local subnet<br/>or extra_networks?"}
    acl -- no --> refused["REFUSED"]
    acl -- yes --> rl{"rate limit OK?"}
    rl -- no --> refused
    rl -- yes --> parse["QueryView::parse<br/><i>header + question, no alloc</i>"]
    parse -- malformed --> formerr["FORMERR or drop"]
    parse --> decide{"policy.decide(client, qname, qtype)"}

    decide -- "allow-listed / not listed" --> cget{"cache.get"}
    decide -- "blocked<br/>(deny · gravity · regex · special)" --> synth["synthesize<br/>0.0.0.0 / :: / arrival IP / NXDOMAIN / NODATA<br/>+ EDE 15"]
    decide -- "local record / DHCP name" --> local["synthesize local answer"]

    cget -- hit --> patch["memcpy + patch ID & TTLs"]
    cget -- miss --> resolve["R: Resolve<br/>forwarder · recursor · ± DNSSEC"]
    resolve --> insert["cache.insert<br/><i>record TTL offsets + CNAME targets</i>"]
    resolve -- "timeout / all upstreams failed" --> servfail["SERVFAIL"]
    insert --> cname
    patch --> cname{"CNAME inspection:<br/>any target blocked for this client?"}
    cname -- yes --> synth
    cname -- no --> tx["send reply<br/>(truncate + TC if > client's UDP size)"]
    synth --> tx
    local --> tx
    servfail --> tx
    refused --> tx
    tx --> ev["QueryEvent → query-log<br/>(try_send, never blocks)"]
    formerr --> ev
```

**Hot-path cost, target:**
- Zero heap allocations on the blocked, local and cache-hit branches.
- Under 100 µs p99 from `recv` to `send` on a Pi Zero 2 W.

### 4.1 Cache miss with coalescing and anti-spoofing

```mermaid
sequenceDiagram
    autonumber
    participant A as Client A
    participant B as Client B
    participant S as dns-server
    participant P as pipeline
    participant U as upstream (forwarder)
    participant Q as Quad9

    A->>S: A? example.com (id 0x1a2b)
    S->>P: handle(request)
    P->>U: resolve(example.com, A)
    U->>Q: A? example.com (id 0x9f31, random src port)
    B->>S: A? example.com (id 0x77c0)
    S->>P: handle(request)
    P->>U: resolve(example.com, A)
    Note over U: same QueryKey (qname, qtype, qclass, DO, CD) already in flight<br/>→ B waits on the same future, no 2nd upstream query
    Q-->>U: response (id 0x9f31)
    Note over U: accept only if id, src addr:port<br/>AND question all match, else ignore (spoof attempt)
    U-->>P: response bytes (shared by both waiters)
    P->>P: cache.insert()
    P-->>S: reply, id rewritten → 0x1a2b
    P-->>S: reply, id rewritten → 0x77c0
    S-->>A: answer
    S-->>B: answer
```

---

## 5. Gravity: from adlists to a memory-mapped hash set

### 5.1 Update flow with zero-downtime swap

```mermaid
sequenceDiagram
    autonumber
    participant CLI as fenrir CLI
    participant API as api
    participant G as gravity (async)
    participant H as adlist hosts
    participant C as compile (blocking thread)
    participant Sn as ArcSwap<PolicySnapshot>

    CLI->>API: POST /api/gravity
    API->>G: trigger (or daily schedule)
    loop each enabled adlist
        G->>H: GET (If-None-Match: etag)
        H-->>G: 200 body · or 304 Not Modified
        G->>G: write lists/<id>.txt (+ etag)
    end
    G->>C: compile(lists, adlist→groups)
    C->>C: parse → normalize (lowercase, IDNA)<br/>→ xxh3 → sort → dedupe (merge adlist sets)
    C->>C: write gravity.bin.tmp → fsync → rename
    C-->>G: stats (domains, invalid lines, per-list counts)
    G->>Sn: manager: mmap new file → build snapshot from the current state → store()
    Note over Sn: in-flight queries finish on the old snapshot.<br/>Old mmap is freed when its last Arc drops<br/>(the renamed-over inode stays valid until then).
```

### 5.2 `gravity.bin` layout ([ADR-002](docs/adr/002-gravity-file.md), exact format in [SPEC-blocklist](SPEC-blocklist.md) §3)

```
offset         size      field
─────────────  ────────  ───────────────────────────────────────────────────
0              8         magic "FNRGRAV\0"
8              4         format version (u32 LE)
12             4         hash algorithm id (1 = xxh3-64; seed A = exact, seed B = ABP suffix)
16             8         N = number of entries (u64 LE)
24             8         M = number of distinct adlist sets
32             4         flags (u32 LE): bit 0 = has suffix entries
36             4         W = u64 words per adlist set (1..=16)
40             24        reserved (pads header to 64 B, cache-line aligned)
64             8·N       hashes   [u64 LE], sorted ascending   ← binary search here
64+8N          2·N       set_ids  [u16 LE], parallel to hashes  ← "which adlists?"
…              0–6       zero padding to an 8-byte boundary
…              M·W·8     set table: M bitsets of W u64 words (bit i = adlist i)
…              8         xxh3 checksum of all bytes above
```

**Two kinds of entry, one array** (D1):
- A plain domain is hashed with seed A and matches only itself.
- An ABP entry `||d^` (or `@@||d^` in an allow list) is hashed as `d` with seed B. It matches
  `d` and every subdomain.

**Allow lists (A4, option c):**
- Allow adlists' entries go into the same file.
- An adlist's type lives in the policy snapshot (`block_mask`, `allow_mask`), not in the file.

**Lookup for `(client, qname)`:**
1. Hash `qname` with seed A, then binary-search `hashes`. About 20 steps for 1M entries, and
   the top levels stay in CPU cache.
2. Only if the suffix flag is set: for every suffix of `qname` (`qname` itself included), hash
   it with seed B and binary-search again.
3. For each hit, read `set_id`, then the set's bitset. OR the bitsets together into `bits`,
   then `AND` with the client's enabled-adlists mask.
4. If `bits & allow_mask ≠ 0`, an antigravity entry matched: forward (this beats gravity and
   regex deny, not exact deny). Otherwise, if `bits & block_mask ≠ 0`, the domain is blocked.

**Memory:**
- 1M entries come to about 10 MB.
- It's file-backed, so the kernel can evict cold pages under memory pressure and reload them from the SD card.
- Startup is just an `mmap` plus a header check. There is no parsing.

**Trade-off:**
- Only hashes are stored, not names.
- "Which list contains `foo.com`?" is still answerable, because each entry carries its adlist bits (SPEC-api §5). The exact line in that list isn't.

---

## 6. Response cache ([ADR-003](docs/adr/003-cache-wire-bytes.md), exact rules in [SPEC-cache](SPEC-cache.md))

```
Key = QueryKey from dns-wire (ADR-008): (qname, qtype, qclass, DO bit, CD bit)
      → the same key upstream uses to merge identical in-flight queries

Entry (one contiguous allocation per entry, made on insert, never on hit)
┌──────────────────────────────────────────────────────────────────────────┐
│ inserted_at: Instant │ min_ttl │ n_ttl │ ttl_offsets[n_ttl]: u16          │
│ CNAME targets: decoded from wire into bounded stack storage on use      │
│ wire: [u8]   ← the upstream response, verbatim                            │
└──────────────────────────────────────────────────────────────────────────┘

Hit:  age = now - inserted_at;  if age ≥ lifetime → miss
      out.extend_from_slice(wire); out[0..2] = client_id;
      for off in ttl_offsets: out[off..off+4] = min(orig_ttl, lifetime) - age
```

- Capacity is a **byte budget** (default 4 MB), not an entry count.
- M4 decodes relevant CNAME targets from raw bytes on every reply/cache hit, without a heap
  sidecar. Conditional routes bypass this cache; in-flight identity includes `RouteId`.
- Eviction is **SIEVE**: measured against LRU and S3-FIFO in M3.7 (+6–9 points of hit ratio over LRU, the cheapest per request; `bench/results/2026-12-18-M3.md`).
- Negative answers (NXDOMAIN/NODATA) are cached for the SOA minimum (RFC 2308), capped by config.
- Optional later: prefetch popular entries shortly before they expire.

---

## 7. Key interfaces (sketch: final versions live in module specs)

```rust
// dns-wire: the one definition of "the same question", shared by cache and upstream (ADR-008).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct QueryKey {
    pub qname: NameBuf,          // lowercase, no trailing dot
    pub qtype: u16,
    pub qclass: u16,
    pub dnssec_ok: bool,         // DO
    pub checking_disabled: bool, // CD
}

// dns-server: the server knows nothing about blocking or caching.
pub trait Handler {
    /// Write the response into `out` (cleared, reused buffer). Return Drop to stay silent.
    async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome;
}
pub struct Request<'a> {
    pub query: QueryView<'a>,    // the server parses once (SPEC-dns-server §3)
    pub client: SocketAddr,
    pub local: IpAddr,           // from IP_PKTINFO, so replies leave from this address
    pub protocol: Protocol,      // Udp | Tcp (named to avoid clashing with upstream::Transport)
}

// upstream: how bytes travel (UDP, TCP, DoH)…
pub trait Transport {
    // Sets a fresh random ID in `query`, accepts only a matching reply (SPEC-upstream §3).
    async fn exchange(&self, query: &mut [u8], key: &QueryKey, deadline: Instant,
                      resp: &mut Vec<u8>) -> Result<(), UpstreamError>;
}
// …and how an answer is obtained. Forwarder, Recursor and Validating<R> implement it.
// Dispatch (ADR-005): Pipeline<R: Resolve> is generic, and the daemon passes one concrete
// enum:  enum Base { Forward(..), Recurse(..) }  enum Resolver { Plain(Base), Validated(Validating<Base>) }
// Forwarder<T: Transport> works the same way, with the daemon's enum UpstreamTransport { Udp, Tcp, Dot, Doh }.
pub trait Resolve {
    async fn resolve(&self, key: &QueryKey, route: RouteId, out: &mut Vec<u8>)
        -> Result<ResolveMeta, ResolveError>;
}

// policy: pure, immutable, cheap to clone the Arc of.
impl PolicySnapshot {
    pub fn decide(&self, client: IpAddr, qname: &Name, qtype: u16) -> Decision;
}
pub enum Decision {
    Forward { route: RouteId },              // normal or conditional-forwarding route
    Block   { reason: BlockReason, mode: BlockMode },
    Local   (LocalAnswerRef),
}

// query-log: fixed size, Copy, about 32 bytes.
#[derive(Clone, Copy)]
pub struct QueryEvent {
    pub at_unix_ms: u64,
    pub client: ClientId,     // interned IP
    pub domain: DomainId,     // interned name
    pub qtype: u16,
    pub status: Status,       // Forwarded | Cached | Gravity | Regex | Denylist | Cname | Local | …
    pub upstream: u8,
    pub rcode: u8,
    pub duration_us: u32,
}
```

Rust 2024 supports `async fn` in traits natively. With a single-threaded runtime, no `Send`
bounds are needed on the hot path.

---

## 8. Startup, reload, shutdown

```mermaid
stateDiagram-v2
    [*] --> LoadConfig: fenrir serve
    LoadConfig --> OpenStore: parse fenrir.toml
    OpenStore --> MapGravity: run migrations
    MapGravity --> BuildSnapshot: mmap gravity.bin (or empty set, then update at once)
    BuildSnapshot --> BindSockets: lists · groups · clients · records
    BindSockets --> Serving: :53 UDP/TCP · :67 · API (never as root)
    Serving --> Serving: SIGHUP → reload [upstream] and [blocking], rebuild snapshot
    Serving --> Serving: edit/gravity/lease change → rebuild snapshot
    Serving --> Draining: SIGTERM / SIGINT
    Draining --> Flushing: stop accepting, finish in-flight (≤ 2 s)
    Flushing --> [*]: final query-log batch → close DB
```

---

## 9. Where each networking lesson lives

| You'll learn… | Module | RFCs |
|---|---|---|
| DNS message format, name compression, why parsers get exploited | dns-wire | 1035, 9619 |
| UDP vs TCP servers, framing, truncation, EDNS0, multi-homed replies | dns-server | 1035, 7766, 6891 |
| Timeouts, retries, spoofing / Kaminsky attack defenses | upstream | 5452, 7766 |
| TTLs, negative caching, eviction algorithms | cache | 2308, 8767 |
| HTTP caching (ETag), streaming parse, atomic file swaps | gravity | 9110 |
| Hashing, memory-mapping, cache-friendly layouts | blocklist | — |
| TLS, HTTP/2, connection reuse | encrypted-upstream | 7858, 8484 |
| Delegation, glue, bailiwick, QNAME minimization | recursor | 1034, 9156 |
| Public-key signatures, chain of trust, authenticated denial | dnssec | 4033–4035, 5155 |
| Broadcast, BOOTP/DHCP state machine, leases | dhcp | 2131, 2132 |

---

## 10. Proposed ADRs (written to `docs/adr/` as each decision is made)

| ADR | Decision | Decided in |
|---|---|---|
| 001 | [Single-thread runtime](docs/adr/001-single-thread-runtime.md): one `LocalRuntime` for all networking, `Rc<RefCell>` hot-path state, axum fits with `Send` API state | **Accepted.** M1.8 with [SPEC-dns-server](SPEC-dns-server.md) |
| 002 | [Gravity file](docs/adr/002-gravity-file.md): hashed, sorted, memory-mapped struct-of-arrays file. Exact + ABP-suffix entries (two seeds), allow lists via snapshot masks (A4) | **Accepted.** M2.2 with [SPEC-blocklist](SPEC-blocklist.md) |
| 003 | [Cache stores wire bytes + TTL offsets](docs/adr/003-cache-wire-bytes.md): whole-message entries, lifetime = smallest TTL, byte budget | **Accepted.** M3.1 with [SPEC-cache](SPEC-cache.md) |
| 004 | [Hand-written hot-path parser](docs/adr/004-hand-written-hot-path-parser.md). hickory-proto for record types and as test oracle | **Accepted.** M1.3 with [SPEC-dns-wire](SPEC-dns-wire.md) |
| 005 | [Resolver dispatch](docs/adr/005-resolver-dispatch.md): an enum in the daemon, a generic pipeline, no `dyn` | **Accepted.** M1 (trait), M8–M9 (variants) |
| 006 | [rustls with AWS-LC](docs/adr/006-tls-ring.md), hybrid PQ + classical TLS and verified HTTPS | Accepted under M4 plan |
| 007 | [Client access](docs/adr/007-client-access-local-subnets.md): directly connected subnets + `extra_networks`, lazy refresh | **Accepted.** M1 |
| 008 | [Shared `QueryKey`](docs/adr/008-shared-query-key.md) for the cache and in-flight merging | **Accepted.** M1 |
| 009 | [API access](docs/adr/009-api-auth.md): loopback only, local token file, no password | **Accepted.** M5.1 |
| 010 | [Encrypted upstream](docs/adr/010-encrypted-upstream.md): DoH only, never a plaintext fallback | **Accepted.** M7.1 |

---

## 11. Open architecture questions

Gaps found while reviewing this document. Each one is resolved here (and in an ADR if it's
architectural) before the milestone it blocks.

| # | Question | Blocks |
|---|---|---|
| A1 | ~~`dyn Resolve` vs native `async fn` in traits~~ **Resolved → [ADR-005](docs/adr/005-resolver-dispatch.md)**: an enum in the daemon, a generic pipeline | — |
| A2 | ~~Which clients count as "LAN"~~ **Resolved → [ADR-007](docs/adr/007-client-access-local-subnets.md)**: directly connected subnets + `extra_networks`, lazy refresh | — |
| A3 | ~~Merge key doesn't match the cache key~~ **Resolved → [ADR-008](docs/adr/008-shared-query-key.md)**: one shared `QueryKey` in dns-wire | — |
| A4 | **Allowlist adlists ("antigravity") in `gravity.bin`.** ~~The ADR-002 layout only models block entries.~~ **Decided 2026-12-17 (option c, recorded in ADR-002):** no format change. Allow adlists' domains go into `gravity.bin` like block entries. The snapshot keeps `block_mask` and `allow_mask` over adlist ids: blocked iff `bits & client & block_mask ≠ 0` and `bits & client & allow_mask = 0`. D1 confirmed: an antigravity hit overrides gravity and regex deny, not exact deny | M2 (ADR-002) |
| A5 | **Resolved in M4:** manual exact/regex allow/deny entries are group-scoped, preserving allow/deny precedence (SPEC-policy §10) | — |
| A6 | **Resolved in M4:** cap name/client tables by entries and name bytes; retain IDs while ring/pending references exist, reclaim at zero; bounded overflow drops/counts events (SPEC-query-log) | — |
| A7 | ~~Rate-limit response~~ **Resolved by D1 (2026-12-17):** REFUSED over UDP and TCP, like Pi-hole. Fixed window per client; refused queries aren't logged (SPEC §1.2) | — |
| A8 | **Resolved in M4:** local CNAME-to-local-target records are included; reject cycles/conflicts and bound chains to 16 links (SPEC-policy §10) | — |
