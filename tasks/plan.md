# Implementation Plan: Fenrir

> Status: **Approved** by Felix on 2026-12-17 (§2 approach and Q1–Q5). Created 2026-12-17.
> Source: [`SPEC.md`](../SPEC.md), [`ARCHITECTURE.md`](../ARCHITECTURE.md), ADR-005/007/008.
> Detailed tasks are in [`todo.md`](todo.md). This plan covers **M1 in detail** and **M2–M4 as
> an outline**. Each later milestone is broken into tasks once its gate (§6) has passed.
> M5–M9 get planned after M4.

## 1. Overview

M1 builds a working DNS forwarder: `dig @127.0.0.1 -p 1053 example.com` is answered via
Quad9 over UDP **and** TCP. It's built from four crates (`dns-wire`, `dns-server`, `upstream`,
`fenrir`) plus the dev-only `testkit`. M2 adds blocking, M3 adds the cache and the first Pi
numbers, and M4 adds Pi-hole's core features (gravity, query log, groups).

## 2. Planning decisions (approved)

1. **Walking skeleton first.** M1 doesn't finish one crate before starting the next. It
   builds the thinnest **UDP-only path end to end** first (Checkpoint C), and then adds EDNS0,
   TCP, ACL, `IP_PKTINFO`, failover and coalescing. Every later task can then be tested with
   `dig` against a running daemon. Module specs are still written one at a time, in build order,
   each just before its crate's first code task.
2. **Specs are their own tasks.** Each `SPEC-<module>.md` (and the ADR due with it) is a
   docs-only task that Felix reviews before any code in that crate. These tasks settle the
   decisions listed in §5.
3. **The M1 handler is temporary.** In M1, the daemon holds a small `ForwardHandler`: parse →
   key → `Forwarder::resolve` → patch ID. `pipeline` replaces it in M2, as the capability map
   says. All wire logic lives in `dns-wire`, so the code thrown away is about 50 lines of glue.
4. **Each code task is one reviewable chunk** of at most about 300 changed lines including tests
   (SPEC §11). Estimates near that limit are split when the task starts, not halfway through.
5. **Risky items go first in their phase.** `IP_PKTINFO` (§6) opens the hardening phase.

## 3. Definition of Done (every task)

The project's standing bar, from SPEC §4, §8 and §11:

- [ ] `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`
      and `cargo test --workspace --all-features` pass on macOS
- [ ] The task's acceptance criteria are met and checked at runtime, not just compiled
- [ ] New behavior has tests that fail without the change (TDD for parsers and decision logic).
      Every new error variant has a test
- [ ] No `unwrap`/`expect` and no unchecked indexing on network data. Malformed input never panics
- [ ] `//!` crate docs explain the concept with RFC sections. Public items have `///` docs
- [ ] About 300 changed lines or fewer. No unrelated changes
- [ ] Chunk summary covers what changed and why, the networking concepts with RFC refs, and how to try it
- [ ] Felix approved → conventional commit (`feat(dns-wire): …`). Push only at checkpoints (D5)

## 4. M1 task list

Full detail (acceptance criteria, verification, files) is in [`todo.md`](todo.md).

### Phase A: Foundation
- [x] M1.1 Repo bootstrap: workspace, lints, toolchain, first commits
- [x] M1.2 CI workflow (GitHub Actions, Linux + macOS; hosted run pending Checkpoint A)
- [x] M1.3 `SPEC-dns-wire.md` + ADR-004 (hand-written hot-path parser; Felix approved)

**Checkpoint A:** workspace builds clean → first push → CI green on both OSes. ✅ Approved

### Phase B: dns-wire core
- [x] M1.4 `NameBuf`: read, bound and normalize wire names
- [x] M1.5 Header, `QueryView::parse`, `QueryKey`
- [x] M1.6 Reply helpers: error responses, ID patch, question-case restore
- [x] M1.7 Differential proptest vs hickory-proto + first fuzz target

**Checkpoint B:** dns-wire core done, fuzz smoke run clean → push. ✅ Approved 2026-12-17

### Phase C: Walking skeleton (UDP end to end)
- [x] M1.8 `SPEC-dns-server.md` + ADR-001 (single-thread runtime)
- [x] M1.9 dns-server: `Handler` trait + UDP listener (+ `testkit` crate)
- [x] M1.10 `SPEC-upstream.md`
- [x] M1.11 upstream: `Transport` trait + UDP transport (+ `FakeUpstream`)
- [x] M1.12 upstream: `Resolve` trait + `Forwarder` (one upstream)
- [x] M1.13 `SPEC-daemon.md` (M1 scope)
- [x] M1.14 daemon: `fenrir serve` wiring, minimal forwarder

**Checkpoint C:** `dig @127.0.0.1 -p 1053 example.com` answered via Quad9 over UDP → push.

### Phase D: EDNS0 + TCP (completes the M1 demo)
- [x] M1.15 dns-wire: EDNS0 OPT parsing (RR walker, DO bit in `QueryKey`)
- [x] M1.16 dns-server: UDP payload size + truncation (TC)
- [x] M1.17 EDNS end to end: forwarder sends OPT, reply OPT handling
- [x] M1.18 dns-server: TCP listener (RFC 7766)
- [x] M1.19 upstream: TCP transport + TC → TCP fallback

**Checkpoint D (M1 demo):** `dig` and `dig +tcp` both answered, and large answers work → push.

### Phase E: Hardening (rest of M1 scope)
- [x] M1.20 Reply from the arrival address (`IP_PKTINFO` / `IPV6_RECVPKTINFO`) ⚠ risk
- [x] M1.21 Client ACL: answer only directly connected subnets (ADR-007)
- [x] M1.22 upstream: multiple upstreams, failover, health
- [x] M1.23 upstream: coalesce identical in-flight queries (ADR-008)

**Checkpoint E:** every M1 capability from SPEC §6 is implemented and tested → push.

### Phase F: Close M1
- [x] M1.24 Fuzz targets (10 min each) + criterion parse bench
- [x] M1.25 M1 benchmark entry, demo, docs update

**Checkpoint F (M1 done):** §6.1 demo passes, fuzzing clean, `bench/results/<date>-M1.md` written → push.

### M1 dependency graph

```
M1.1 ─┬─ M1.2
      └─ M1.3 ── M1.4 ── M1.5 ──┬── M1.6 ── M1.7
                                │     │
         ┌──────────────────────┼─────┴───────────────┐
      M1.8 ── M1.9 ─────────────┼──────┐           M1.10 ── M1.11 ── M1.12
                │               │      │                              │
                │               │   M1.13 ──── M1.14 ◄────────────────┘   ◆ C
                │            M1.15 ──┬── M1.16 (+M1.9)
                │                    └── M1.17 (+M1.12, M1.14)
                ├── M1.18                      M1.12 ── M1.19                ◆ D
                ├── M1.20                      M1.12 ── M1.22
                └── M1.21                      M1.12 + M1.15 ── M1.23        ◆ E
                                      M1.17 ── M1.24 ── M1.25                ◆ F
```

**Parallel work:** the dns-server tasks (M1.9, M1.18, M1.20, M1.21) and the upstream tasks
(M1.11, M1.12, M1.19, M1.22, M1.23) don't depend on each other. Felix reviews one chunk at a
time, so the default is still serial. The graph allows reordering, e.g. if a review stalls.

## 5. Decisions to settle in the M1 module specs

Small, local decisions. Listed here so none of them gets missed. Each one is settled in the
spec task shown and doesn't need an answer now.

| Spec | Decision |
|---|---|
| dns-wire (M1.3) | `NameBuf` layout (inline `[u8; 255]` + len, dotted text). How to handle labels that contain `.` or non-printable bytes: reject, or escape? |
| dns-wire (M1.3) | Restoring the question case: copy the client's qname bytes over the reply's question (same length, never compressed) |
| dns-wire (M1.3) | Which RCODEs the error-response builder covers, and its RA/RD/CD/OPT echo rules |
| dns-server (M1.8) | **Who parses:** the server parses once (it needs the client's EDNS size for truncation) and passes `QueryView` in `Request`, or the handler parses again |
| dns-server (M1.8) | Name clash: `Request.transport` vs `upstream::Transport`. Proposal: rename the server's to `Protocol` |
| dns-server (M1.8) | FORMERR vs silent drop. Defaults: UDP in-flight cap, TCP connection cap, TCP idle timeout, max UDP payload (1232, DNS Flag Day 2020). TCP pipelining (sequential first?) |
| upstream (M1.10) | Build the upstream query from `QueryKey` (needed for coalescing: one query serves many clients) instead of forwarding client bytes |
| upstream (M1.10) | EDNS policy: always send OPT (1232, DO/CD from the key); strip OPT for non-EDNS clients; rewrite the reply's OPT payload size to ours? |
| upstream (M1.10) | Source port: let the OS pick its (randomized) ephemeral port, or pick our own random port and retry on `EADDRINUSE` |
| upstream (M1.10) | Who sets the random ID (transport or forwarder). Timeout, retry and total-deadline defaults. Health and selection algorithm |
| upstream (M1.10) | Coalescing inside `Forwarder`, or as a `Coalescing<R: Resolve>` decorator so the recursor (M8) gets it for free |
| daemon (M1.13) | M1 config schema, `deny_unknown_fields`, log levels, `ForwardHandler` behavior table (FORMERR / NOTIMP / SERVFAIL cases) |

## 6. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| `IP_PKTINFO`/`IPV6_RECVPKTINFO` through nix `recvmsg`/`sendmsg` on a tokio socket behaves differently on macOS and Linux | Med | First task of Phase E. A Linux CI test with `127.0.0.2` proves it. Fallback: one socket per interface address (ARCHITECTURE §3 already mentions per-address listeners) |
| EDNS passthrough details (OPT for non-EDNS clients, payload sizes, DO/CD) go subtly wrong | Med | Decided in SPEC-upstream. End-to-end tests for EDNS and non-EDNS clients (M1.17) |
| Chunks hit the 300-line limit (TCP listener, coalescing, PKTINFO) | Med | Estimated at M; split when the task starts if the estimate grows |
| Crate versions in SPEC §3 (nix 0.32, rand 0.10, …) have API changes the spec examples don't reflect | Low | Pinned in M1.1. `Cargo.lock` committed |
| CI runners lack IPv6 loopback, or tests depend on the host's interfaces | Low | Tests use loopback only. IPv6 tests skip with a message if `::1` can't be bound. ACL tests inject the interface list |
| Fuzzing needs nightly + cargo-fuzz, which aren't installed | Low | Prerequisite before M1.7 (§8) |
| axum needs `Send` futures, but ADR-001 puts the API on the single `!Send` runtime thread | Med (M5) | Checked while writing ADR-001 (M1.8), so M5 doesn't force a redesign |
| FTL v6 research (D1) changes §1.2 semantics | Med (M2) | Gate G2: research happens before SPEC-policy |
| Pi access, Wi-Fi noise and cross-compile setup delay M3 numbers | Med (M3) | Gate G3. USB Ethernet fallback (SPEC §2) |

## 7. Open questions

**Answered 2026-12-17:** Q1–Q5 are all approved as proposed. Q3's features and Q5's lints
are recorded in SPEC §3 and §8. Q4: Felix kept CI after discussing why it's needed (the Linux-only paths).

**Before M1.1 (answered):**
1. **Approve the approach in §2:** walking skeleton, spec tasks, temporary M1 handler.
2. **Approve SPEC.md and ARCHITECTURE.md?** M1.1 commits them. Should their status change
   from "Draft/proposal" to "Approved v1" in that commit?
3. **Crate features and dev dependencies for M1.** "Enabling extra features" needs approval (SPEC §11):
   - tokio: `rt`, `net`, `time`, `macros`, `sync`, `signal`, `io-util`
   - nix: `socket`, `uio` (`recvmsg`/`sendmsg` + cmsg), `net` (already approved in ADR-007)
   - socket2: `all`
   - clap: `derive`. serde: `derive`. tracing-subscriber: `fmt`, `env-filter`
   - hickory-proto as a **dev-dependency** of dns-wire in M1 (oracle). proptest, criterion
   - `libfuzzer-sys` in `fuzz/`. **Not listed in §3**, but cargo-fuzz requires it
4. **CI actions:** `actions/checkout`, `dtolnay/rust-toolchain`, `Swatinem/rust-cache`. OK?
5. **Extra lints** to enforce §8 mechanically:
   - `clippy::indexing_slicing = "deny"` in `dns-wire` and `dns-server` (enforces "never index into network data")
   - `clippy::cast_possible_truncation = "deny"` workspace-wide (enforces "`try_from` instead of `as`")

**Needed before Phase F:**
6. **M1 benchmark entry:** the first Pi deploy is in M3. Is a macOS-loopback baseline
   (criterion + `dnsperf` over loopback, clearly marked "not reference hardware") enough for M1?

**Needed at Gate G2 (answered 2026-12-17):** Felix approved Q7 and Q8 as proposed. Same day:
A4 → option (c), no format change (ARCHITECTURE §11); the TCP pipelining fix (decision-log #33)
becomes **M2's first task**; the M2 crate features are approved (SPEC §3). D1 runs next, and the
M2 tasks are adjusted to its findings.

7. **M2 demo source:** "a domain from a local list file returns `0.0.0.0`", but list parsing
   (`gravity`) comes in M4. Proposal: `blocklist` gets a builder that takes normalized domains,
   and in M2 the daemon reads plain one-domain-per-line files named in the config. M4's
   gravity replaces that.
8. **QueryEvent in M2:** `pipeline` depends on `query-log` (M4). Proposal: in M2 the pipeline
   emits to a `QueryEventSink` trait with a no-op implementation, and query-log implements it in M4.

## 8. Prerequisites on the Mac

| Needed by | Install |
|---|---|
| M1.7 (fuzz) | `rustup toolchain install nightly && cargo install cargo-fuzz` (installed in M1.7) |
| M1.25 (loopback bench) | `brew install dnsperf` |
| M3 (Pi build) | `brew install zig && cargo install cargo-zigbuild && rustup target add aarch64-unknown-linux-musl` |

## 9. M2–M4 outline (detailed after each gate)

Each milestone opens with a **gate**: the open decisions it depends on are resolved and
recorded, then its tasks get the full Step-4 treatment in `todo.md`.

### M2 Sinkhole: blocklist → policy (global lists) → pipeline
**Gate G2:** D1 (check Pi-hole FTL v6 semantics) done; A4 (allowlist adlists, "antigravity",
in `gravity.bin`) decided in ADR-002; Q7, Q8 answered.

Outline (about 13 tasks): TCP pipelining (decision-log #33, RFC 7766 §6.2.1.1) → D1 research → ADR-002 + `SPEC-blocklist` → blocklist writer
(tmp + fsync + rename) → blocklist reader (mmap, header and checksum check, the one allowed
`unsafe`) → blocklist property tests + lookup bench → `SPEC-policy` → dns-wire blocked-answer
synthesis (NULL/NXDOMAIN/NODATA/IP, zero allocations) → policy: exact allow/deny + gravity +
`decide()` order → policy: regex lists (`RegexSet`), special domains, blocking modes →
`SPEC-pipeline` → `Pipeline<R: Resolve>` replaces `ForwardHandler` → daemon: list files +
`ArcSwap` snapshot + demo test.
**Demo:** a domain from a local list file returns `0.0.0.0`.

### M3 Fast: cache → bench harness → first Pi deploy
**Gate G3:** ADR-003 (cache layout) reviewed; Pi reachable, and Felix has approved running
commands on it (SPEC §11); zig/zigbuild installed.

Outline (about 9 tasks): dns-wire response walker (TTL offsets, CNAME targets, SOA minimum)
→ `SPEC-cache` + ADR-003 → byte-capped LRU cache with TTL math → negative caching (RFC 2308)
→ pipeline cache path (hit = memcpy + patch) → counting allocator in `testkit` +
zero-allocation tests (blocked, cache hit) → eviction bench: LRU vs SIEVE vs S3-FIFO, then
choose → `bench/` harness (query files, dnsperf scripts) → zigbuild cross-compile + first Pi
run + `bench/results/<date>-M3.md`.
**Demo:** cache hits make zero allocations. First Pi numbers recorded.

### M4 Pi-hole core: store → gravity ∥ query-log → policy+ → CNAME inspection, rate limit
**Gate G4:** A5 (groups for manual allow/deny), A6 (size limit on the query-log name table),
A7 (rate-limit response) and A8 (local CNAME records) resolved; D1 findings in SPEC-policy;
ADR-006 (rustls + ring) written; SQLite schema reviewed **before** its first migration is
committed.

Outline (about 18 tasks):
- **store:** schema + migrations, writer thread, read-only connections.
- **gravity:** conditional download (ETag/IMS) → parsers (hosts / plain / ABP subset) + IDNA
  → compile → hot swap with 0 failed queries.
- **query-log** (parallel to gravity): intake, ring, interning (A6), counters, top-N sketch,
  batched flush, 30-day prune.
- **policy:** groups/clients + adlist masks, local records, conditional-forwarding routes (`RouteId`).
- **CNAME inspection.**
- **Rate limit** (A7).
- **End-to-end tests:** per-client blocking; query history survives a restart.

**Demo:** gravity built from real adlists, per-client blocking, query history survives a restart.

### M5–M9
Planned after M4 (api, cli, systemd/privilege drop, dhcp, encrypted upstream, recursor, dnssec).
