# Spec: Fenrir — a Pi-hole-style DNS sinkhole in Rust

> Status: **Approved v1** (2026-12-17). Global spec + capability map.
> Per-module specs (`SPEC-<module-id>.md`) are written one at a time, in build order.

---

## 1. Objective

**What:** A network-wide ad/tracker blocker (DNS sinkhole) with Pi-hole's feature set
(minus the web UI), written in Rust, shipped as one static binary for a Raspberry Pi.

**Why, in priority order:**
1. **Learn networking** by building the DNS server, forwarder, cache, recursive resolver,
   DNSSEC validator and DHCP server from the socket level up. Libraries are used only for
   tedious parts: DNS record type definitions, TLS, HTTP, SQLite, crypto primitives.
2. **Very low resource use**: runs well on a Pi Zero 2 W (the reference device, §2), and is
   measured against Pi-hole on the same hardware.
3. **Daily use** as the home network's DNS server.

**User:** Felix, who runs a home network (≤ 50 devices) and is learning networking. Fenrir is
operated through a **CLI and an HTTP API**. There is no web UI.

**Collaboration model:** The agent implements in **small, reviewable chunks**. Felix reviews
each chunk before the next one starts. Every chunk summary explains the networking concepts
involved, with RFC references.

### 1.1 Feature scope (Pi-hole parity minus web UI)

| Feature | What it does | Modules | Milestone |
|---|---|---|---|
| DNS server (UDP + TCP) | Answers DNS questions from LAN devices on port 53 | dns-server | M1 |
| Forwarding | Passes questions it can't answer itself to upstream resolvers. Default: Quad9 (`9.9.9.9`, `149.112.112.112`, `2620:fe::fe`), over DoH since M7 | upstream | M1 |
| Blocking ("gravity") | Downloads blocklists and answers blocked domains with `0.0.0.0` / `::`, so ads never load | blocklist, gravity, policy | M2/M4 |
| Allow/deny lists (exact + regex) | Manual overrides. Allow always wins | policy | M2/M4 |
| Cache | Keeps answers for their TTL, so repeat lookups are answered locally in microseconds | cache | M3 |
| Query log & statistics | Records who asked what, when, and what happened. Keeps totals and top-N lists | query-log, store | M4 |
| Per-client groups | Different rules per device (e.g. stricter for a kid's tablet) | policy, store | M4 |
| Local DNS records | Your own names, e.g. `nas.home → 192.168.1.10` | policy | M4 |
| Conditional forwarding | Sends questions about the local network (`*.fritz.box`, reverse lookups of `192.168.x.x`) to the router, so device names show up | policy, upstream | M4 |
| CNAME inspection | Blocks a domain that is an alias (CNAME) of a blocked domain. Defeats "CNAME cloaking" by trackers | pipeline | M4 |
| Rate limiting | Stops one misbehaving device from flooding the server | dns-server | M4 |
| HTTP API + CLI | Manage lists, view stats and logs, trigger updates | api, cli | M5 |
| DHCP server | Hands out IP addresses instead of the router. Fenrir learns device hostnames and advertises itself as the DNS server | dhcp | M6 |
| DNS-over-HTTPS upstream | Encrypts queries to the upstream, so the ISP can't read or tamper with them | encrypted-upstream | M7 |
| Recursive resolver | Resolves names by asking root → TLD → authoritative servers directly, so no single provider sees all your queries (replaces Pi-hole + unbound) | recursor | M8 |
| DNSSEC validation | Checks answer signatures cryptographically. Forged answers become `SERVFAIL` | dnssec | M9 |

**Out of scope** (each can be added later through a spec update):
- Web UI.
- DHCPv6 and Router Advertisements. IPv6 clients learn Fenrir's IPv6 address from the
  router's Router Advertisements (RDNSS, RFC 8106) instead. Fenrir still *answers* DNS over
  IPv6. See §13, D6.
- Serving DoT/DoH *to clients*.
- Pi-hole database or API compatibility, and Teleporter import.
- Windows, and 32-bit ARM.

### 1.2 Pi-hole semantics we follow

Checked against the Pi-hole FTL v6.9 source (D1; findings and source lines in
[`docs/research/D1-ftl-v6.md`](docs/research/D1-ftl-v6.md)). Places where Fenrir
deliberately differs are marked **Differs**.

- **Decision order.** The first step that matches decides:
  1. Blocking is switched off → forward. Special domains are off too.
  2. Exact allow, then regex allow → forward. Allow beats every step below.
  3. Special domain → its fixed reply (below).
  4. Exact deny → blocked.
  5. Allowlist subscription ("antigravity") → forward. It overrides gravity and regex deny,
     but **not** exact deny.
  6. Gravity → blocked.
  7. Regex deny → blocked. The first matching regex in list order counts.

  The result records which list matched, for stats.
- **Gravity entries come in two kinds:**
  - A plain domain matches exactly: `ads.example.com` does *not* block `x.ads.example.com`.
  - An ABP entry `||example.com^` matches the domain **and every subdomain**. Allowlist
    subscriptions use `@@||example.com^`. No other ABP syntax is supported.
- **Wildcards** in the manual lists are regexes: a wildcard `example.com` is stored as `(^|\.)example\.com$`.
- **Regex lists** match case-insensitively. **Differs:** they use Rust `regex` syntax, which
  is close to Pi-hole's POSIX ERE. Back-references and FTL's `;querytype=` / `;invert` /
  `;reply=` options are rejected with a clear error. The options are on the M4 backlog.
- **Adlists are assigned to groups. Clients are assigned to groups.** A client is blocked by a gravity entry only if the entry comes from an adlist in one of the client's groups. Unknown clients belong to the `default` group.
- **Allowlist subscriptions ("antigravity").** An adlist can be of type `allow` (step 5 above).
- **Blocking modes** (`NULL` is the default):

  | Mode | A | AAAA | ANY | Other types |
  |---|---|---|---|---|
  | `NULL` | `0.0.0.0` | `::` | both records | NODATA |
  | `IP` | arrival IPv4 | arrival IPv6 | both records | NODATA |
  | `IP-NODATA-AAAA` | arrival IPv4 | NODATA | NODATA | NODATA |
  | `NXDOMAIN` | NXDOMAIN | NXDOMAIN | NXDOMAIN | NXDOMAIN |
  | `NODATA` | NODATA | NODATA | NODATA | NODATA |

  "Arrival" is the address the query arrived on (`Request.local`), unless a fixed IPv4 or
  IPv6 address is configured. A blocked reply always has RA=1 and AD=0. AA=1 only when it
  holds address records. Address records have a TTL of 2 s (configurable). NXDOMAIN and NODATA
  replies carry no SOA. When the query has EDNS, the reply carries an Extended DNS Error
  (RFC 8914) with code 15 "Blocked" and the text `gravity`, `denylist`, `regex` or `special`.
  The setting is `none` / `code` / `text`, default `text`.
- **Special domains** are all on by default, and each can be switched off. Allow entries override them:
  - `use-application-dns.net`, **A and AAAA only** → NXDOMAIN. This tells Firefox not to
    switch to DoH on its own. Other types are forwarded.
  - `mask.icloud.com` and `mask-h2.icloud.com` → NXDOMAIN (iCloud Private Relay).
  - `resolver.arpa` and its subdomains → NODATA. This tells clients there is no Designated
    Resolver (RFC 9462 §4).
  - **Differs:**
    - There's no `_esni.` rule. ESNI is obsolete, replaced by ECH.
    - The `pi.hole` and hostname answers arrive with local records (M4).
- **Rate limit:** 1000 queries per 60 s per client by default. Over the limit, queries get
  **REFUSED over UDP and TCP**, never a silent drop. A limited client stays limited until it
  spends a whole interval under the limit. Refused queries aren't logged.

---

## 2. Reference hardware

| | |
|---|---|
| **Reference device** | Raspberry Pi **Zero 2 W** (quad-core Cortex-A53 @ 1 GHz, **512 MB RAM**), Raspberry Pi OS Lite **64-bit**. This is the target hardware: every target in §12.2 is measured here. If it runs well on the Zero, it runs well on any Pi |
| **Also runs on** | Pi 3, Pi 4 and Pi 5 run the same binary. They aren't benchmarked |
| **Network link** | **Wi-Fi by default** (2.4 GHz; the Zero 2 W has no Ethernet port). Wi-Fi power saving is turned off (`iw wlan0 set power_save off`), because it causes latency spikes. A **USB Ethernet adapter** on the OTG port is optional: for clean benchmark runs, or if Wi-Fi proves unreliable. Every benchmark result records which link it used |
| **Target triple** | `aarch64-unknown-linux-musl`: one static binary, no runtime dependencies |
| **Dev machine** | macOS arm64. Everything builds and tests on macOS. Linux-only optimizations sit behind `cfg(target_os = "linux")`, with a portable fallback |

---

## 3. Tech stack

Rust stable **1.97**, edition **2024**, one Cargo workspace. Versions were current when this
was written and are pinned by `Cargo.lock`.

| Crate | Version | Purpose | Used by |
|---|---|---|---|
| tokio | 1.54 | Async runtime (`current_thread` on the hot path), UDP/TCP, timers | most |
| hickory-proto | 0.26 (`default-features = false, features = ["std"]`; `dnssec-ring` at M9) | Record types, building non-hot-path responses, **test oracle** | dns-wire, recursor, dnssec |
| socket2 | 0.6 | Socket options (`SO_REUSEPORT`, `IPV6_V6ONLY`, buffer sizes) | dns-server, upstream, dhcp |
| nix | 0.32 | `recvmsg`/`sendmsg` + control messages (`IP_PKTINFO`), root check | dns-server, dhcp, fenrir |
| rand | 0.10 | CSPRNG for query IDs, source ports and the API token | upstream, fenrir |
| xxhash-rust | 0.8 (xxh3) | Stable 64-bit domain hash for the compiled blocklist file | blocklist |
| memmap2 | 0.9 | Memory-maps the compiled blocklist | blocklist |
| arc-swap | 1.9 | Lock-free hot swap of the policy snapshot | policy, pipeline |
| regex | 1.13 | Regex allow/deny lists (`RegexSet`) | policy |
| idna | 1.1 | Normalizes internationalized domains to punycode | gravity, api |
| rusqlite | 0.43 (`bundled`) | SQLite persistence | store |
| axum | 0.8 | HTTP API server | api |
| serde_json | 1.0 | API and CLI JSON | api, fenrir |
| reqwest | 0.13 (`default-features = false`, `rustls-no-provider`, `http2`) | HTTP client: list downloads, DoH | gravity, encrypted-upstream |
| rustls | 0.23 (AWS-LC provider; hybrid PQ + classical TLS) | TLS for DoH and downloads. `tokio-rustls` 0.26 only for `testkit`'s DoH server | encrypted-upstream, testkit |
| ring | 0.17 | Crypto primitives for DNSSEC signature checks | dnssec |
| serde + toml | 1.0 / 1.2 | Config file | fenrir |
| clap | 4.6 (derive) | CLI parsing | fenrir |
| thiserror / anyhow | 2.0 / 1.0 | Typed errors in libraries / contextual errors in the binary | all |
| tracing / tracing-subscriber | 0.1 / 0.3 | Structured logging | all |
| mimalloc | 0.1 | Allocator (musl's malloc is slow). **Adopted only if a benchmark shows a win** | fenrir |

**Approved crate features** (M1; anything beyond this needs approval, §11):
- tokio: `rt`, `net`, `time`, `macros`, `sync`, `signal`, `io-util`
- nix: `socket`, `uio` (`recvmsg`/`sendmsg` + control messages), `net` (`getifaddrs`, ADR-007)
- socket2: `all`
- clap: `derive`. serde: `derive`. tracing-subscriber: `fmt`, `env-filter`
- M2 (approved 2026-12-17): xxhash-rust: `xxh3` (it enables nothing by default). memmap2,
  arc-swap, regex: default features
- M4 (approved autonomous plan): rusqlite: `bundled`; idna: defaults;
  reqwest: no defaults, `rustls-no-provider`, `http2`; rustls: no defaults, `aws_lc_rs`, `std`,
  `tls12` (ADR-006). tokio `sync` also serves the store's async acknowledgements.
- M5 (approved at Gate G5): axum: no defaults, `http1`, `json`, `query`, `tokio`. serde_json:
  defaults. nix: also `user`
- M7 (Gate G7): nothing new in the binary. `testkit` alone uses axum's `http2` and tokio-rustls

**Dev tools:**
- Crates: proptest 1.12, criterion 0.8, libfuzzer-sys 0.4 (in `fuzz/` only, required by cargo-fuzz).
- hickory-proto is a dev-dependency of dns-wire until a non-test use needs it.
- Tools to install: cargo-fuzz (nightly), `dnsperf`, `zig` + `cargo-zigbuild`.

**TLS provider (ADR-006, revised with Felix's explicit approval):**
- AWS-LC offers hybrid X25519MLKEM768 **and** conventional X25519/P-256. Keep TLS 1.3
  and TLS 1.2 compatibility; never require a PQ-capable server or disable certificate checks.
- Install the provider explicitly with reqwest `rustls-no-provider`; no ring deprecation
  exception or version downgrade. Ring remains a separate future DNSSEC primitive choice.
- Non-FIPS aarch64-musl needs a C/C++ cross-compiler; verify the actual static zigbuild.

**Deliberately not used** (they are what we're here to learn): `hickory-server`,
`hickory-resolver`, `hickory-recursor`, `hickory-client`.

---

## 4. Commands

```bash
# Build & check (run before every chunk is presented)
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features

# Run locally on an unprivileged port
cargo run -p fenrir -- serve --config deploy/fenrir.dev.toml   # 127.0.0.1:1053, API 127.0.0.1:8053
dig @127.0.0.1 -p 1053 example.com A
dig @127.0.0.1 -p 1053 +tcp example.com AAAA

# CLI (talks to a running daemon's API)
cargo run -p fenrir -- --config deploy/fenrir.dev.toml status   # all commands: SPEC-api §9
cargo run -p fenrir -- --config deploy/fenrir.dev.toml gravity update
cargo run -p fenrir -- --config deploy/fenrir.dev.toml log tail --client 192.168.1.23
cargo run -p fenrir -- --config deploy/fenrir.dev.toml deny add --regex '(^|\.)doubleclick\.net$'

# Tests that need internet access (opt-in, never in the default run)
cargo test --workspace -- --ignored

# Micro-benchmarks
cargo bench -p fenrir-dns-wire
cargo bench -p fenrir-blocklist

# Fuzzing (nightly)
cargo +nightly fuzz run dns_query_parse -- -max_total_time=600

# Release build for the Pi
#   one-time: brew install zig && cargo install cargo-zigbuild
#             rustup target add aarch64-unknown-linux-musl
cargo zigbuild --release --target aarch64-unknown-linux-musl -p fenrir

# Load test, run from the wired PC on the LAN
dnsperf -s <pi-ip> -d bench/queries/cached.txt -l 30 -Q 20000
```

---

## 5. Project structure

```
fenrir/
├── Cargo.toml              workspace: members, shared deps, [workspace.lints], release profile
├── SPEC.md                 this file: global spec + capability map
├── SPEC-<module-id>.md     per-module specs, written in build order
├── ARCHITECTURE.md         runtime architecture, data flow, diagrams
├── crates/
│   ├── fenrir/             binary: `serve` (daemon) + CLI subcommands   [modules: daemon, cli]
│   │   └── tests/          end-to-end tests (daemon in-process, real sockets on loopback)
│   ├── dns-wire/           package `fenrir-dns-wire`   (one crate per module id)
│   ├── dns-server/
│   ├── upstream/
│   ├── cache/
│   ├── blocklist/
│   ├── policy/
│   ├── pipeline/
│   ├── store/
│   ├── gravity/
│   ├── query-log/
│   ├── api/                also holds the request/response types shared with the CLI
│   ├── dhcp/
│   ├── encrypted-upstream/
│   ├── recursor/
│   ├── dnssec/
│   └── testkit/            dev-only: fake upstream/authoritative servers, packet builders,
│                           allocation-counting allocator
├── fuzz/                   cargo-fuzz targets (one per wire parser)
├── bench/                  query files, load-test scripts, results/<date>-<milestone>.md
├── deploy/                 fenrir.toml (example), fenrir.dev.toml, fenrir.service (systemd)
├── docs/adr/               architecture decision records
└── tasks/                  plan.md, todo.md
```

**Placement rules:**
- Unit tests go inline (`#[cfg(test)] mod tests`).
- Crate-level integration tests go in `crates/<id>/tests/`.
- Benchmarks go in `crates/<id>/benches/`.
- Each crate is named `fenrir-<module-id>` and lives in `crates/<module-id>/`.

**Files on the Pi:**

| Path | Content | Write frequency |
|---|---|---|
| `/etc/fenrir/fenrir.toml` | Static settings: listen addresses, upstreams, cache size, blocking mode, DHCP range | manual |
| `/var/lib/fenrir/fenrir.db` | Managed entities: adlists, domains (allow/deny), groups, clients, local records, DHCP leases | on change |
| `/var/lib/fenrir/queries.db` | Query history and long-term stats. Retention **30 days** (configurable), pruned once a day | one batch per flush interval |
| `/var/lib/fenrir/gravity.bin` | Compiled blocklist, memory-mapped | each gravity update |
| `/var/lib/fenrir/lists/` | Last good copy of each adlist, plus its ETag for conditional requests | each gravity update |
| `/var/lib/fenrir/cli.token` | Token for the CLI on the same machine, mode 0600 (ADR-009) | each start |

---

## 6. Capability map

Each module is one crate. Cargo enforces the dependency arrows, and there are no cycles.
Each interface is specified in the spec of the module that provides it.
↻ marks a module that grows over several milestones.

| Module id | Responsibility | Depends on | First in |
|---|---|---|---|
| `dns-wire` | Zero-copy parse of header + question, name normalization, `QueryKey` (the one key shared by cache and in-flight merging, ADR-008), answer synthesis (blocked/local), ID and TTL patching, EDNS0 OPT handling | — | M1 |
| `dns-server` | UDP and TCP listeners (RFC 7766 framing, idle timeouts), EDNS0 buffer sizes, truncation, replies from the address the query arrived on (`IP_PKTINFO`), LAN-only ACL (directly connected subnets, ADR-007), per-client rate limit. Defines the `Handler` trait | dns-wire | M1 |
| `upstream` | Forwarding over UDP/TCP: random ID + source port, strict response matching, timeouts and retries, TCP fallback on TC bit, coalescing identical in-flight queries, upstream health and selection. Defines the `Transport` trait (how bytes travel) and the `Resolve` trait (how an answer is obtained); the forwarder is the first `Resolve` implementation | dns-wire | M1 |
| `blocklist` | Compact, memory-mapped domain set with per-entry adlist membership. File format and lookup | — | M2 |
| `policy` ↻ | Immutable, hot-swappable decision snapshot: allow/deny (exact + regex), gravity, groups and clients, blocking mode, special domains, local records, conditional-forwarding routes | blocklist, dns-wire | M2 |
| `pipeline` ↻ | The hot path: policy → local → cache → `R: Resolve` (generic; the daemon passes one enum covering forwarder or recursor, optionally wrapped by the dnssec validator, see ADR-005). CNAME inspection. Emits one `QueryEvent` per query. Implements dns-server's `Handler` (M2.12) | dns-wire, dns-server, policy, cache, upstream | M2 |
| `cache` | Byte-capped, TTL-aware response cache in wire format. Negative caching (RFC 2308). Eviction policy chosen by benchmark | dns-wire | M3 |
| `store` | SQLite schema and migrations, typed access to managed entities and query history. Owns the single DB writer thread | — | M4 |
| `gravity` | Downloads adlists (ETag / If-Modified-Since), parses hosts / plain / ABP-subset formats, normalizes and dedupes, compiles `gravity.bin`, triggers a hot swap | blocklist, store, encrypted-upstream (TLS provider) | M4 |
| `query-log` | Non-blocking event intake implementing pipeline's sink, bounded interning/ring, counters/top-N, batched persistence | store, pipeline, dns-wire, dns-server, policy | M4 |
| `api` | HTTP JSON API (axum), loopback only: routes, token check, limits, the `Edit` type shared with the CLI. The daemon answers its requests | store (types) | M5 |
| `daemon` ↻ | Lives in `crates/fenrir`. Config, wiring, live state (manager task), signals (SIGHUP reload, graceful shutdown), systemd unit | all of the above | M1 |
| `cli` | Lives in `crates/fenrir`. Subcommands that call the API (SPEC-api §9). Offline `check-config` | api (types) | M5 |
| `dhcp` | DHCPv4 server (RFC 2131/2132): DISCOVER/OFFER/REQUEST/ACK, leases, static reservations, hostnames → local DNS | store | M6 |
| `encrypted-upstream` | DoH `Transport` (RFC 8484, HTTP/2) with connection reuse; the TLS provider shared with gravity | upstream, dns-wire | M7 |
| `recursor` | `Resolve` implementation doing iterative resolution from root hints: referrals, glue, bailiwick checks, CNAME chasing, QNAME minimization (RFC 9156), infrastructure cache | dns-wire, upstream (traits + UDP/TCP transport), cache | M8 |
| `dnssec` | `Resolve` decorator for chain-of-trust validation (RFC 4033–4035): DNSKEY/DS/RRSIG, NSEC/NSEC3 denial, trust anchor, AD bit, bogus → SERVFAIL | dns-wire, upstream (traits), cache | M9 |

### 6.1 Build order

Every milestone ends with a demo command and a benchmark entry in `bench/results/`.

| | Milestone | Build order | Demo / done when |
|---|---|---|---|
| **M1** | Forwarder | dns-wire → dns-server ∥ upstream → daemon (minimal) | `dig @127.0.0.1 -p 1053 example.com` is answered via upstream over UDP **and** TCP |
| **M2** | Sinkhole | blocklist → policy (global lists only) → pipeline | A domain from a local list file returns `0.0.0.0` |
| **M3** | Fast | cache → bench harness → first Pi deploy | Cache hits are allocation-free. First Pi numbers recorded |
| **M4** | Pi-hole core | store → gravity ∥ query-log → policy (groups, clients, local records, conditional forwarding) → CNAME inspection, rate limit | Gravity built from real adlists. Per-client blocking works. Query history survives a restart |
| **M5** | Operable | live state → api → cli → service (systemd, SIGHUP) | Runs as a service on the Pi, managed fully through the CLI |
| **M6** | DHCP | dhcp | A device gets a lease, and its hostname resolves |
| **M7** | Encrypted upstream | encrypted-upstream | `tcpdump` on the Pi shows upstream traffic only on 443 |
| **M8** | Recursive | recursor | Resolves with no upstream configured |
| **M9** | DNSSEC | dnssec | `dig +dnssec` sets AD for signed zones. `dnssec-failed.org` → SERVFAIL |

---

## 7. Performance & resource design

### 7.1 Principles
1. **Measure first.** Build the naive version, benchmark it, then optimize. Every optimization chunk includes before/after numbers.
2. **The hot path doesn't allocate.** Blocked, local-record and cache-hit answers make zero heap allocations. A test enforces this.
3. **Nothing on the hot path blocks.** No SQLite, no file I/O, no lock held across `.await`. Events enter a preallocated runtime-local queue; when full, the event is dropped and a counter goes up (SPEC-query-log).
4. **Everything is bounded.** Cache bytes, log ring, in-flight queries, TCP connections and per-client rate all have configurable caps.
5. **Idle means asleep.** No polling timers. Periodic work (log flush, gravity schedule) uses long sleeps.
6. **Few SD-card writes.** Batched SQLite transactions in WAL mode, and no per-query writes.

### 7.2 Key designs

| Area | Design | Why |
|---|---|---|
| Parsing | Read only the header + question, borrowing from the packet. Upstream answers are passed through as raw bytes with only the ID rewritten. Full parsing happens only on cache insert, and later in recursor/dnssec | Fully decoding every message costs allocations we rarely need |
| Cache | Store the response wire bytes plus the offsets of every TTL field, and the CNAME targets for inspection | A hit is one memcpy, a 2-byte ID write and a few 4-byte TTL writes |
| Blocklist | `gravity.bin` holds a sorted `[u64]` of xxh3 hashes of normalized domains, plus a parallel `[u16]` "adlist-set id" (struct-of-arrays). It's memory-mapped. Exact entries take one binary search. ABP `\|\|d^` entries are hashed with a second seed, and they're looked up by walking the name's suffixes, only when the file contains any (header flag) | 1M domains ≈ 10 MB, versus ~60–80 MB for `HashSet<String>`. Instant startup. False-match chance ≈ 5·10⁻¹⁴ per query |
| Reloads | A new policy snapshot is built off the hot path and published with `ArcSwap` | No locks per query and no downtime during gravity updates |
| Runtime | One `current_thread` tokio runtime for DNS, upstream, API and DHCP. One SQLite writer thread. Gravity compiles on a capped blocking thread | One core is far more than a home LAN needs. Less memory and fewer context switches |
| Sockets | Socket options via `socket2`. `IP_PKTINFO` / `IPV6_RECVPKTINFO`, so replies leave from the address the query arrived on. Later, `recvmmsg`/`sendmmsg` batching (Linux) | Correct on hosts with several addresses. Hands-on syscall-level tuning |
| Query log | Fixed-size `QueryEvent` (~32 B) in a ring buffer. Domains are interned, so each name is stored once. A heavy-hitter sketch for top-N. Flushed to `queries.db` once per interval | Memory stays bounded and the SD card wears less |
| Build | `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = true`, static musl | One small binary that's easy to deploy |
| Scale-out (only if needed) | N `current_thread` runtimes, each with its own `SO_REUSEPORT` socket and nothing shared | Uses all 4 cores without locks. Not expected to be necessary |

### 7.3 Memory budget (forwarding mode, 1M-domain gravity)

| Component | Estimate |
|---|---|
| Blocklist (memory-mapped, backed by the page cache) | ~10 MB |
| Response cache (byte cap, default) | 4 MB |
| Query-log ring (100k events + interned names) | ~5 MB |
| Policy snapshot (lists, regex, groups) | ~1 MB |
| Runtime, sockets, buffers, code | ~5 MB |
| **Target RSS** | **< 30 MB** (stretch goal < 20 MB) |

---

## 8. Code style

Example of the expected style:

```rust
//! Zero-copy view of an incoming DNS query.
//!
//! Only the header (RFC 1035 §4.1.1) and the single question (§4.1.2) are parsed.
//! The rest of the packet stays as raw bytes; the hot path never needs it.

use crate::name::{NameBuf, NameError};

const HEADER_LEN: usize = 12;

/// Borrowed view into a query packet. Never allocates.
#[derive(Debug)]
pub struct QueryView<'a> {
    packet: &'a [u8],
    id: u16,
    /// Lowercased, no trailing dot, stored inline (≤ 255 bytes, RFC 1035 §2.3.4).
    qname: NameBuf,
    qtype: u16,
    question_end: usize,
}

impl<'a> QueryView<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self, ParseError> {
        let header: &[u8; HEADER_LEN] = packet
            .first_chunk()
            .ok_or(ParseError::Truncated)?;
        let qdcount = u16::from_be_bytes([header[4], header[5]]);
        if qdcount != 1 {
            // RFC 9619: QDCOUNT > 1 is effectively unsupported everywhere.
            return Err(ParseError::QuestionCount(qdcount));
        }
        let (qname, offset) = NameBuf::read(packet, HEADER_LEN)?;
        let [t0, t1, _c0, _c1] = *packet
            .get(offset..offset + 4)
            .and_then(|s| s.first_chunk::<4>())
            .ok_or(ParseError::Truncated)?;
        Ok(Self {
            packet,
            id: u16::from_be_bytes([header[0], header[1]]),
            qname,
            qtype: u16::from_be_bytes([t0, t1]),
            question_end: offset + 4,
        })
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("packet truncated")]
    Truncated,
    #[error("expected exactly 1 question, got {0}")]
    QuestionCount(u16),
    #[error(transparent)]
    Name(#[from] NameError),
}
```

**Conventions:**
- **Naming:** Standard Rust naming. Crates are `fenrir-<module-id>`. Wire-protocol names follow the RFC (`qname`, `qtype`, `rcode`, `ancount`).
- **Errors:** Libraries use `thiserror` enums, never `anyhow`. The binary uses `anyhow` with `.context(...)`.
- **No panics on input:**
  - `unwrap`/`expect` are denied by clippy outside tests (`clippy.toml`: `allow-unwrap-in-tests`).
  - Never index into network data without a bounds check; use `get`, `first_chunk` and `from_be_bytes`.
    `clippy::indexing_slicing` is denied in the wire-handling crates (`dns-wire`, `dns-server`).
  - Use `try_from` instead of truncating `as` casts. `clippy::cast_possible_truncation` is denied workspace-wide.
- **`unsafe`:**
  - `unsafe_code = "deny"` workspace-wide.
  - Only `fenrir-blocklist` may opt out, for the memory map, with a `// SAFETY:` comment.
  - Dev-only exception: `fenrir-testkit`'s counting allocator implements `GlobalAlloc`
    (forwarding to `System`) for the zero-allocation tests (§9; M3.6, decision-log #71).
  - Anything else needs approval first.
- **Docs:**
  - Every crate starts with `//!` docs explaining the networking concept and citing RFC sections.
  - Public items get `///` docs.
  - Comments explain *why*.
- **Hot path:**
  - Functions take caller-owned buffers (`&[u8]`, `&mut Vec<u8>` reused).
  - No `String` or `format!`.
  - No `info!` per query; per-query logs are `trace!`.
- **Time:** Use monotonic `Instant` for TTLs and timeouts. Unix timestamps are only for storage.
- **Formatting:** `rustfmt` defaults. Imports are grouped std / external / crate.

---

## 9. Testing strategy

| Level | Tool | Where | Covers |
|---|---|---|---|
| Unit | `cargo test` | inline `mod tests` | Parsers, policy decisions, cache TTL math, every error variant |
| Property / differential | proptest + hickory-proto as oracle | `crates/<id>/tests/` | Our parser agrees with hickory-proto on generated messages (both accept with the same result, or both reject) |
| Fuzz | cargo-fuzz | `fuzz/` | Every wire parser: DNS query, DNS response walker, DHCP, DoH body. No panics, no hangs |
| Integration | tokio tests on loopback + `testkit` fakes | `crates/<id>/tests/` | UDP/TCP framing, truncation → TCP retry, timeouts, coalescing, upstream failover |
| End-to-end | daemon in-process, temp config + temp SQLite | `crates/fenrir/tests/` | Pi-hole parity checklist (§1.1, §1.2) |
| Allocation | counting global allocator (`testkit`) | `crates/pipeline/tests/` | Zero allocations for blocked, local and cache-hit paths |
| Micro-bench | criterion | `crates/<id>/benches/` | Parse, blocklist lookup, cache hit, policy decision |
| Load | dnsperf on the Pi | `bench/` | Throughput, latency percentiles, RSS. Recorded per milestone |

**Rules:**
- TDD for parsers and decision logic: write the failing test first.
- Every bug fix comes with a regression test. Every fuzz crash goes into the corpus and gets a unit test.
- Default `cargo test` is **hermetic**: loopback and fakes only. Tests that need the internet are `#[ignore]`.
- Coverage is aimed at, not enforced:
  - ≥ 80% line coverage for dns-wire, blocklist, cache, policy, dhcp and dnssec (`cargo llvm-cov`, optional tool).
  - Every `ParseError` / decision branch has a test.
- Before a milestone closes, each fuzz target runs for 10 minutes without a crash.

---

## 10. Security baseline

- **Not an open resolver.** Only clients from loopback, from a subnet the host has an
  interface address in, or from `server.extra_networks` get answers. Everyone else gets
  `REFUSED`. This prevents DNS amplification attacks and works with ISPs that change the
  IPv6 prefix. There is no "answer everyone" mode. See ADR-007.
- **Per-client rate limiting.** The default matches Pi-hole (§1.2).
- **Cache-poisoning defenses:**
  - Query IDs come from a CSPRNG, with a fresh random source port per upstream query.
  - A response is accepted only if the ID, source address/port **and** question all match.
  - The recursor adds bailiwick checks. 0x20 case randomization is optional at M8.
- **Least privilege.** systemd grants `CAP_NET_BIND_SERVICE` (and `CAP_NET_RAW` only if DHCP needs it), so Fenrir never runs as root. `fenrir serve` refuses to start as root (SPEC-daemon §13.6).
- **Bounded parsers:**
  - Label ≤ 63 bytes, name ≤ 255 bytes.
  - The number of compression-pointer jumps is limited.
  - No recursion on attacker-controlled data.
- **API** (ADR-009, SPEC-api):
  - Listens on `127.0.0.1` only. Remote use goes through SSH, so plain HTTP (D4) never crosses the
    network.
  - Every request needs the token from `cli.token`, which only root and the `fenrir` user can read.
    That includes reading, because the query log is private.

---

## 11. Boundaries

**Always:**
- Work one task from `tasks/todo.md` at a time, at most about **300 changed lines including tests**. Then stop and wait for review.
- Chunk summary covers:
  - what changed, and why;
  - the networking concepts involved, with RFC references;
  - how to try it (a `dig` / CLI command).
- Before presenting a chunk, `fmt`, `clippy -D warnings` and all tests pass on macOS.
- Commit only after Felix approves the chunk. Use conventional commits (`feat(dns-wire): …`).
- Update `SPEC*.md` / `ARCHITECTURE.md` *before* code when a decision changes.
- Treat every network input as hostile: bounds-check it and never panic.
- Back every performance claim with measured numbers.

**Ask first:**
- Adding a dependency not listed in §3, or enabling extra features of a listed one.
- Using `unsafe` outside the blocklist memory map.
- Changing the capability map, module boundaries, or approved cross-crate interfaces.
- SQLite schema changes once a migration has been committed.
- Changing security defaults: ACL, rate limit, bind addresses, API auth.
- Deviating from the Pi-hole semantics in §1.2.
- Pushing to the remote outside a checkpoint (D5), or running commands on the Pi.
- Changing the CI workflow once it exists (decision D5).

**Never:**
- Use `hickory-server`, `hickory-resolver`, `hickory-recursor` or `hickory-client`.
- Answer non-LAN clients by default.
- Use predictable query IDs or fixed source ports.
- Panic on malformed packets, or `unwrap` network data.
- Do blocking I/O (SQLite, file reads) on the tokio runtime threads.
- Write to SQLite per query.
- Access the internet in the default test run.
- Skip or delete failing tests, or weaken assertions, to get green.
- Commit secrets (API token, keys).

---

## 12. Success criteria

### 12.1 Functional
- Every milestone demo in §6.1 passes.
- Every feature in §1.1 and every semantic in §1.2 is covered by an end-to-end test.
- Every wire parser survives 10 minutes of fuzzing.
- The zero-allocation test passes for blocked, local-record and cache-hit paths.

### 12.2 Performance
Measured on the reference device (§2), a Pi Zero 2 W: release `aarch64-musl` build, gravity
with 1M domains, default config.

Most targets depend only on the Pi itself. The two network targets (end-to-end LAN latency and
cache-hit throughput) also depend on the link (§2). They are measured over Wi-Fi by default
and stay **provisional** until the first measurement. If Wi-Fi noise dominates the results,
they are measured over USB Ethernet instead, and the report says so.

| Metric | Target |
|---|---|
| Steady-state RSS, forwarding mode (after 24 h) | **< 30 MB** (stretch < 20 MB) |
| Steady-state RSS, recursor + DNSSEC | < 50 MB |
| Server-side processing p99, blocked or cached query | < 100 µs |
| End-to-end LAN latency p99, blocked or cached (dnsperf) | < 2 ms |
| Cache-hit throughput | ≥ 10k QPS with < 0.1% loss |
| Idle CPU (no traffic, 10-minute average) | < 1% |
| Startup to serving, 1M-domain gravity | < 1 s |
| Gravity compile of 1M domains (excluding download) | < 30 s, < +64 MB peak RSS, **0 failed queries** during the swap |
| SQLite write transactions | ≤ 1 per flush interval (default 60 s) |
| Stripped binary, all features | < 15 MB |
| Head-to-head vs Pi-hole v6 on the same Pi | Report in `bench/results/`. Fenrir has lower RSS and equal-or-better p99 |

---

## 13. Decisions & open questions

### 13.1 Decided

| # | Decision | Applies in |
|---|---|---|
| D1 | **Done 2026-12-17.** Pi-hole FTL v6.9 checked: the decision order, ABP entries (subdomain match), the blocking modes, special domains, the rate-limit response (REFUSED) and the regex dialect. Findings are in [`docs/research/D1-ftl-v6.md`](docs/research/D1-ftl-v6.md), applied in §1.2, and carried into `SPEC-policy.md` | before M2 |
| D2 | Default upstream: **Quad9** (`9.9.9.9`, `149.112.112.112`, `2620:fe::fe`), **encrypted with DoH** since M7 (Felix, G7-2). Plaintext only when configured | M1, M7 |
| D3 | Query history is kept for **30 days** (configurable) | M4 |
| D4 | API uses **plain HTTP** with a token, no TLS. Since M5.1 it's reachable only from the same machine, with no password login (§10, ADR-009) | M5 |
| D5 | **CI: GitHub Actions** runs fmt / clippy / test on Linux + macOS. Remote: `origin` = `https://github.com/pasTa4667/fenrir.git`. Commit identity: `pasTa4667 <langbeinfelix8@gmail.com>` (repo-local git config). **Push after each checkpoint** in `tasks/plan.md`, not after every commit | M1 |
| D6 | DHCP is **IPv4 only**. IPv6 DNS works through the router's RA/RDNSS pointing at Fenrir's IPv6 (ULA) address, which the deploy guide documents | M6 |

### 13.2 Open: architecture

Tracked in [`ARCHITECTURE.md` §11](ARCHITECTURE.md#11-open-architecture-questions) (A1–A8).
A1–A3 are resolved (ADR-005, ADR-007, ADR-008). A4 (option c) and A7 (REFUSED) were decided at
Gate G2. A5, A6 and A8 are resolved in M4 (SPEC-policy §10 and SPEC-query-log).
