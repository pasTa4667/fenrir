# Implementation Plan: Fenrir

> Status: **Approved** by Felix on 2026-12-17 (§2 approach and Q1–Q5). Created 2026-12-17.
> **M3 closed for software work; physical-Pi validation explicitly deferred by Felix.**
> Checkpoints K–L approved; existing commits pushed through `d0e533b` before M4 planning.
> **M4 software complete: M4.1–M4.28 and checkpoints M–T done.** macOS/Linux gates,
> real-adlist/per-client/restart demos, both 10-minute fuzz runs and static ARM64-musl
> runtime checks pass. See `bench/results/2026-12-18-M4.md`. Physical-Pi tests deferred.
> M4 is pushed (`c94b950`) and hosted CI is green on it.
> **M5 (§13) and M7 (§14, DoH only) are done** in the autonomous run of 2026-12-29, except for the
> wrong-clock boot, which needs a real Pi. Results: `bench/results/2026-12-29-M5.md` and `-M7.md`;
> decisions: `decision-log.md` #107–#135. Nothing is pushed yet, and **G7-2 (encrypted by default?) is
> open for Felix.** M6 (DHCP) is skipped for now; M8 and M9 are not planned yet.
> **M2 done**: implemented in the autonomous run of 2026-12-17, checkpoints G–J approved by
> Felix and pushed 2026-12-18; every decision taken on the way is in [`decision-log.md`](../decision-log.md).
> Source: [`SPEC.md`](../SPEC.md), [`ARCHITECTURE.md`](../ARCHITECTURE.md), ADR-005/007/008.
> Detailed tasks are in [`todo.md`](todo.md). This plan covers **M1 (done) and M2 in detail**
> (§10, after Gate G2 on 2026-12-17), **M3 in §11, M4 in §12, M5 in §13 and M7 in §14**.
> Physical-Pi measurements remain a separate deferred follow-up, not a passed test.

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
| FTL v6 research (D1) changes §1.2 semantics | ~~Med (M2)~~ | **Happened and handled at Gate G2:** §1.2 rewritten, M2 replanned (§10) |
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
becomes **M2's first task**; the M2 crate features are approved (SPEC §3). D1 was done the same
day ([`docs/research/D1-ftl-v6.md`](../docs/research/D1-ftl-v6.md)), and Felix approved the
seven decisions it raised (§10.1). **Gate G2 has passed.**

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
**Gate G2: passed 2026-12-17.** The detailed plan is in §10, and the tasks are in `todo.md`.
**Demo:** a domain from a local list file returns `0.0.0.0`.

### M3 Fast: cache → bench harness → first Pi deploy
**Gate G3:** software requirements complete; **physical-Pi access and measurements explicitly
deferred by Felix** (no device yet), not passed. Detailed in §11; checkpoints K–L closed
for software work and pushed through `d0e533b`.

Outline (about 9 tasks): dns-wire response walker (TTL offsets, CNAME targets, SOA minimum)
→ `SPEC-cache` + ADR-003 → byte-capped LRU cache with TTL math → negative caching (RFC 2308)
→ pipeline cache path (hit = memcpy + patch) → counting allocator in `testkit` +
zero-allocation tests (blocked, cache hit) → eviction bench: LRU vs SIEVE vs S3-FIFO, then
choose → `bench/` harness (query files, dnsperf scripts) → zigbuild cross-compile + first Pi
run + `bench/results/<date>-M3.md`.
**Demo:** cache hits make zero allocations. First Pi numbers recorded.

### M4 Pi-hole core: store → gravity ∥ query-log → policy+ → CNAME inspection, rate limit
**Complete: detailed evidence in §12, `todo.md` and the M4 benchmark report.** Gate G4
contracts and decisions are recorded in the module specs/decision log. The outline below
is retained as the milestone scope; the module contracts settle Gate G4 before their code.
**Gate G4:** A5 (groups for manual allow/deny), A6 (size limit on the query-log name table)
and A8 (local CNAME records) resolved (A7 was settled by D1: REFUSED); D1 findings in SPEC-policy;
ADR-006 (rustls + AWS-LC, hybrid PQ and classical TLS) written; SQLite schema reviewed **before** its first migration is
committed.

Outline (about 18 tasks):
- **store:** schema + migrations, writer thread, read-only connections.
- **gravity:** conditional download (ETag/IMS) → parsers (hosts / plain / ABP subset) + IDNA
  → compile → hot swap with 0 failed queries.
- **query-log** (parallel to gravity): intake, ring, interning (A6), counters, top-N sketch,
  batched flush, 30-day prune.
- **policy:** groups/clients + adlist masks, local records, conditional-forwarding routes (`RouteId`).
- **CNAME inspection.**
- **Rate limit:** REFUSED over UDP and TCP, fixed window, not logged (SPEC §1.2).
- **Carried over from D1:** the gravity parser accepts only `||d^` / `@@||d^` as ABP
  syntax. ECS client identity (FTL's `dns.EDNS0ECS`) is a question for groups and clients.
  `pi.hole` / hostname answers come with local records. Regex options (`;querytype=`,
  `;invert`, `;reply=`) are on the backlog.
- **End-to-end tests:** per-client blocking; query history survives a restart.

**Demo:** gravity built from real adlists, per-client blocking, query history survives a restart.

### M5–M9
M5 (api, cli, service) is planned in §13 and M7 (encrypted upstream) in §14. M6 (DHCP) is
skipped for now: it's only needed if the router can't hand out Fenrir as the DNS server. M8
(recursor) and M9 (DNSSEC) are planned when they come up.

## 10. M2 plan (Gate G2 passed 2026-12-17)

### 10.1 Gate G2 outcome (approved by Felix, 2026-12-17)

- **Q7:** the M2 list source is plain list files named in the config (details in 3 below). M4's gravity replaces them.
- **Q8:** `QueryEventSink` trait, no-op in M2.
- **A4:** option (c).
- **TCP pipelining** is the first M2 task.
- **M2 crate features:** approved.
- **D1** ([`docs/research/D1-ftl-v6.md`](../docs/research/D1-ftl-v6.md)) raised seven decisions:

1. **ABP suffix entries** go into the same sorted array as exact entries. They're hashed with a
   second xxh3 seed, and a header flag skips the suffix walk when there are none
   (ARCHITECTURE §5.2).
2. **The M2 list files** accept plain domains and `||d^` (`@@||d^` in allow files). One file is
   one adlist.
3. **All five blocking modes.** `IP` mode uses the arrival address, with an optional fixed
   IPv4/IPv6 address.
4. **Extended DNS Error** 15 "Blocked" with a text in blocked replies. Setting `none` / `code` /
   `text`, default `text`.
5. **Special domains:** add `resolver.arpa` (NODATA). No `_esni.` rule. The `pi.hole` and
   hostname answers go to M4 local records.
6. **Regex:** Rust `regex`, case-insensitive. Back-references and `;` options are rejected with
   a clear error. The options go on the M4 backlog.
7. **SPEC fixes:** SPEC §1.2 is rewritten to the verified behavior, A7 is resolved (REFUSED),
   and the SPEC §7.2 blocklist row is corrected.

### 10.2 Approach

- **Same rules as M1** (§2): spec tasks before code, chunks of about 300 lines or fewer, risky
  items first.
- **Order:** TCP pipelining (carried over, independent), then the blocklist (it holds the only
  `unsafe`), then blocked answers and policy, then pipeline and daemon.
- **No store before M4.** Adlist files and the manual allow/deny/regex lists come from
  `fenrir.toml` (Q7).
- **Global lists only.** Every client gets every adlist (the client mask is all ones). Groups
  come in M4.
- **Snapshot.** The policy snapshot is built once at startup and published through `ArcSwap`.
  Reloading (SIGHUP) is M5. `ArcSwap` is used now anyway, so M4's hot swap doesn't change the
  hot path.
- **Zero-allocation test.** The test for blocked answers waits for M3's counting allocator.
  Synthesis writes only into the reused `out` buffer, so it's built for that test.

### 10.3 Task list

Full detail is in [`todo.md`](todo.md). The checkpoint letters continue from M1.

**Phase G: TCP pipelining**
- [x] M2.1 dns-server: concurrent pipelined TCP queries (decision-log #33)

**Checkpoint G:** `dnsperf -m tcp` no longer shows head-of-line blocking → push. ✅

**Phase H: Blocklist**
- [x] M2.2 ADR-002 + `SPEC-blocklist.md`
- [x] M2.3 blocklist: builder + atomic writer
- [x] M2.4 blocklist: mmap reader + lookup ⚠ (the only `unsafe`)
- [x] M2.5 blocklist: property tests + lookup bench

**Checkpoint H:** a 1M-entry `gravity.bin` builds, opens and answers correctly → push. ✅

**Phase I: Blocked answers + policy**
- [x] M2.6 `SPEC-policy.md` + SPEC-dns-wire amendment (blocked answers)
- [x] M2.7 dns-wire: blocked-answer synthesis
- [x] M2.8 dns-wire: EDNS + Extended DNS Error in blocked replies
- [x] M2.9 policy: snapshot, exact lists, gravity and antigravity
- [x] M2.10 policy: regex allow/deny
- [x] M2.11 policy: special domains, blocking switch, reply selection

**Checkpoint I:** `decide()` follows SPEC §1.2 step by step, and every blocked reply shape is
tested → push. ✅

**Phase J: Pipeline + daemon**
- [x] M2.12 `SPEC-pipeline.md` + SPEC-daemon amendment (M2 config)
- [x] M2.13 pipeline: `Pipeline<R: Resolve>` replaces `ForwardHandler`
- [x] M2.14 daemon: list files → `gravity.bin` → snapshot → `ArcSwap` (M2 demo)
- [x] M2.15 M2 benchmark entry, demo, docs

**Checkpoint J (M2 done):** a domain from a local list file returns `0.0.0.0` → push, then Gate G3. ✅
Approved by Felix and pushed 2026-12-18 (daaf701).

### 10.4 Dependency graph

```
M2.1                                                          ◆ G  (independent)

M2.2 ── M2.3 ── M2.4 ── M2.5                                  ◆ H
                  │
M2.6 ──┬── M2.7 ── M2.8
       └── M2.9 (+M2.4) ── M2.10 ── M2.11                    ◆ I
M2.12 (+M2.6) ── M2.13 (+M2.8, M2.11) ── M2.14 ── M2.15     ◆ J
```

**Parallel work:** M2.1 is independent of everything else. After M2.6, the dns-wire track
(M2.7–M2.8) and the policy track (M2.9–M2.11) don't depend on each other. The default is still
serial, one chunk at a time.

### 10.5 Decisions to settle in the M2 module specs

Small, local decisions, each settled in the spec task shown. They don't need an answer now.

| Spec | Decision |
|---|---|
| dns-server (M2.1) | Per-connection cap on concurrent queries (proposal: 16), and whether it's configurable. Mechanism: `JoinSet::spawn_local` or a select loop over in-flight futures (no new crate). Does the idle timeout pause while queries are in flight? What do EOF and a write error do to in-flight queries? |
| blocklist (M2.2) | Seed values A/B. Max adlists (bitset width), and what happens past 65,535 distinct adlist sets. Verify the checksum on every open (a few ms for 10 MB), or only after writing? Missing file: empty set or error? Shape of the `lookup` result |
| blocklist (M2.2) | Does the builder take already-normalized names (dns-wire `NameBuf` rules), or normalize them itself? |
| policy (M2.6) | Keep `decide(client, …)` from ARCHITECTURE §7 with `client` unused until M4, or add the parameter in M4? Exact lists as `HashSet<NameBuf>` or as hashes in a sorted `Vec`? `IP` mode when the address family doesn't match (AAAA over IPv4): NODATA, or the same interface's other address from `getifaddrs`? |
| policy (M2.6) | Limits on regex count and compiled size. Does one bad regex fail the snapshot build, or is it skipped with a warning (Pi-hole skips it)? |
| dns-wire (M2.6) | Blocked answers for QCLASS ≠ IN. The OPT payload size in blocked replies. Where the reply-kind type lives (dns-wire, so that policy and pipeline share it) |
| pipeline (M2.12) | Which `QueryEvent` fields M2 fills (there's no interning before M4). Where the EDNS fix-up of forwarded replies lives once `ForwardHandler` is gone |
| daemon (M2.12) | Config shape for list sources (`[[blocking.adlists]] path + kind`, or two arrays). Data directory default for dev and for the Pi (`/var/lib/fenrir`). Missing list file: fail at startup or warn? Manual allow/deny/regex lists in `fenrir.toml` until M4's store |

### 10.6 M2 risks

| Risk | Impact | Mitigation |
|---|---|---|
| Concurrency bugs in TCP pipelining: interleaved writes, replies lost on cancel, unbounded reading | Med | One writer per connection, a cap with backpressure, tests with a slow handler, 20 repeated runs (as in M1.18) |
| The mapped file changes underneath (truncated or edited in place) → SIGBUS kills the daemon | Med | Replace only by rename, never write in place. Open read-only. Documented in the `// SAFETY:` comment and ADR-002. The daemon owns the data directory |
| Rust `regex` handles some community Pi-hole regexes differently from POSIX ERE | Med | Reject what we can't support with a clear error. Test a corpus of widely used community regexes (M2.10) |
| Blocked-answer details (AA, EDE, ANY, no SOA) drift from FTL | Low | Each row of SPEC §1.2 is a test. hickory parses every reply. The D1 doc pins FTL source lines |
| Compiling 1M domains at startup is single-threaded and slows boot on the Pi | Low (M2) | Measured in M2.15 on the Mac. In M4, gravity compiles on a blocking thread and hot-swaps |
| M2.1, M2.13 and M2.14 exceed the ~300-line limit | Med | Each of those tasks says where to split |

## 11. M3 plan (autonomous run, 2026-12-18)

### 11.1 Gate G3

Felix asked for M3 to run autonomously with every decision logged in `decision-log.md`
(#59 onwards) instead of stopping, the same rules as the M2 run.

- **ADR-003** is written in M3.1 and used under that approval (review with the log).
- **zig + cargo-zigbuild** are installed on the Mac (plan §8).
- **The Pi is not reachable** from this Mac (no host in `~/.ssh/config`, no `*.local` answer),
  and running commands on it needs Felix's approval (SPEC §11). Everything up to the Pi run
  is built. **Update for M4:** Felix has no physical Pi and explicitly deferred this run;
  it does not block M4. See decision-log #78.

### 11.2 Approach

- **Same rules as M1/M2** (§2): spec tasks before code, chunks of about 300 lines, risky items
  first, one commit per task.
- **Order:** specs → the dns-wire reply walker (the only new parser) → the cache crate →
  negative caching → pipeline wiring → the zero-allocation proof → eviction bench → bench
  harness → cross-compile and the Pi.
- **Measure first** (SPEC §7.1.1): the cache starts as LRU. The eviction bench decides whether
  SIEVE or S3-FIFO replaces it, with numbers.
- **The cache sits behind policy** (ARCHITECTURE §4): only queries policy forwards look in
  it, so M4's per-client rules stay correct without client-specific cache keys.
- **CNAME targets wait for M4.** The outline put them in the walker, but nothing reads them
  before M4's CNAME inspection; that task adds them (decision-log #60).

### 11.3 Task list

Full detail is in [`todo.md`](todo.md). The checkpoint letters continue from M2.

**Phase K: Cache**
- [x] M3.1 `SPEC-cache.md` + ADR-003 + amendments (dns-wire walker, pipeline, daemon `[cache]`)
- [x] M3.2 dns-wire: reply walker (TTL offsets, minimum TTL, SOA negative TTL)
- [x] M3.3 cache: `fenrir-cache`, byte-capped LRU, TTL math
- [x] M3.4 cache: negative caching (RFC 2308) and what is never cached
- [x] M3.5 pipeline + daemon: cache path, `[cache]` config
- [x] M3.6 testkit: counting allocator + zero-allocation tests (blocked, cache hit)

**Checkpoint K:** a repeated `dig` is answered from the cache with a falling TTL, and the
blocked and cache-hit paths make zero allocations → push. ✅ Approved by Felix's current
instruction; pushed through `d0e533b`. Hosted CI status has not been verified.

**Phase L: Numbers**
- [x] M3.7 Eviction bench: LRU vs SIEVE vs S3-FIFO → choose
- [x] M3.8 `bench/` harness: query files, dnsperf script, cache-hit micro-bench, Mac run
- [x] M3.9 Software portion: cross-compile (zigbuild), Pi deploy script and Mac/Linux results.
  **Physical-Pi run deferred by Felix: no device yet; no Pi measurements claimed.**

**Checkpoint L (M3 software done):** ✅ Approved by Felix's current instruction and pushed
through `d0e533b`; the physical-device criterion is explicitly waived for now, not passed.
Hosted CI status has not been verified.

### 11.4 Dependency graph

```
M3.1 ── M3.2 ── M3.3 ── M3.4 ── M3.5 ── M3.6                 ◆ K
                          └──────────── M3.7
M3.5 ── M3.8 ── M3.9                                          ◆ L
```

### 11.5 M3 risks

| Risk | Impact | Mitigation |
|---|---|---|
| Serving a cached answer with a wrong TTL or for the wrong question | High | TTL math is unit-tested with an injected clock; the key is ADR-008's `QueryKey`; the reply goes through the same ID/case/OPT fix-up as a fresh one |
| The allocation test is flaky because other test threads allocate | Med | Count per thread (const thread-local), poll the handler future by hand on the test thread |
| The Pi isn't reachable, so M3 can't close | High | Everything else is done first; M3.9 stops with a ready deploy script |
| `QueryKey` (≈ 264 B inline) dominates small entries' memory | Low | Counted in the byte budget; measured in M3.7/M3.8; a compact key is a later optimization (ADR-008 allows it) |

## 12. M4 execution plan (approved by Felix)

### 12.1 Scope and execution contract

Felix requested autonomous execution **through M4 only**, routine decisions recorded in
`decision-log.md`, the existing commits pushed first, and earlier milestone checkpoints
closed. The initial push is complete (`d0e533b`). There is no physical Pi: M3's on-device
measurements and any M4 Pi tests are **deferred, not passed**.

Felix gave the single explicit `/build auto` approval: **“approve”**.
Execute serially in dependency order, log decisions instead of routine review
stops, and make one verified commit per task (splitting oversized tasks before coding).
Do not delegate, deploy, change auth/ACL defaults, run destructive migrations, or proceed
past M4. High-risk/irreversible work still requires explicit sign-off. The current request
authorizes the initial push, not automatic future checkpoint pushes.

### 12.2 Decisions for the module specs

- **A5:** manual exact and regex allow/deny entries belong to groups, just like Pi-hole.
  Existing unscoped rules seed the default group. Preserve SPEC §1.2 precedence.
- **A6:** cap interned domain/client tables by entries and bytes; release names only after
  ring and pending-batch references are gone. Bounded overflow drops/counts events and
  must never reuse IDs while referenced. A bounded top-N sketch must not retain names
  forever. Prove behavior under unique-name churn.
- **A8:** include local CNAME records along with A/AAAA/PTR; reject cycles and cap chains.
  Local replies retain the zero-allocation guarantee.
- **Client identity:** socket source IP only; no trusted EDNS Client Subnet identity in M4.
  Exact IP wins over longest-prefix network, otherwise the default group.
- **Persistence:** separate `fenrir.db` (managed entities) and `queries.db` (history), one
  writer thread, bounded channel, WAL and batched history transactions. Write the initial
  schema contract before its migration; never destructively alter user data in this run.
- **Gravity:** preserve local-file compatibility; conditional HTTP(S), IDNA and hosts/plain/
  ABP-subset parsing; retain last-good files/snapshot on failure. Compile off-runtime.
- **Route correctness:** cache and coalescing must be route-isolated, without adding client
  identity to `QueryKey`. Specify the smallest compatible representation in M4.13.
- **Logging boundary:** settle the event/sink contract without introducing a pipeline ↔
  query-log dependency cycle; preserve fixed-size non-blocking intake and allocation tests.
- **Rate limit:** implement the existing SPEC defaults, not new security defaults: shared
  UDP/TCP client state, 1000/60 s, REFUSED, full under-limit-interval recovery, no query log.
- **TLS:** ADR-006 now selects rustls with AWS-LC, hybrid PQ **and** conventional TLS,
  under Felix's explicit provider-change approval; use only SPEC-listed dependencies/features.
  Default tests stay hermetic; real adlist/network demos are explicitly opt-in.

### 12.3 Ordered task list

Acceptance criteria, verification, dependencies and likely files are in `todo.md`.

- [x] M4.1 Store contract and initial schema
- [x] M4.2 Store migrations
- [x] M4.3 Store writer and managed entities
- [x] M4.4 Store history batches and retention
- [x] M4.5 Gravity contract
- [x] M4.6 Gravity parsers
- [x] M4.7 Conditional adlist downloads
- [x] M4.8 Compile and publish gravity candidates
- [x] M4.9 Query-log contract
- [x] M4.10 Bounded intake, ring and interning
- [x] M4.11 Counters and top-N sketch
- [x] M4.12 Batched query persistence and drain
- [x] M4.13 Policy groups, local records and routes contract
- [x] M4.14 Client groups and adlist masks
- [x] M4.15 Group-scoped manual rules
- [x] M4.16 Local-answer wire synthesis
- [x] M4.17 Local record policy
- [x] M4.18 Conditional forwarding and route isolation
- [x] M4.19 CNAME reply walking and cache metadata
- [x] M4.20 Pipeline local answers and CNAME inspection
- [x] M4.21 Rate-limit contract
- [x] M4.22 Bounded rate-limit state machine
- [x] M4.23 UDP/TCP rate-limit admission
- [x] M4.24 Daemon managed-state bootstrap
- [x] M4.25 Daemon gravity update and hot swap
- [x] M4.26 Daemon query-log lifecycle
- [x] M4.27 M4 end-to-end parity regressions
- [x] M4.28 M4 runtime demo, benchmarks and closeout

### 12.4 Checkpoints and verification

| Checkpoint | Tasks | Required evidence |
|---|---|---|
| M: Store | 1–4 | Idempotent schema, managed entity round-trips, durable batch history |
| N: Gravity | 5–8 | Parser/conditional-HTTP tests, last-good candidate behavior |
| O: Query log | 9–12 | Bounded churn, counters/top-N, batches and shutdown drain |
| P: Client policy | 13–15 | Default/network clients, scoped manual/adlist precedence |
| Q: Answers | 16–20 | Local wire correctness, route isolation, CNAME/cache/client parity |
| R: Rate limit | 21–23 | Threshold/recovery and UDP/TCP REFUSED without handler/log |
| S: Daemon | 24–26 | Persistent managed state, zero-failure swaps, history on restart |
| T: M4 done | 27–28 | End-to-end parity, real-adlist demo, benchmark report, static build |

Each code task: RED → minimum GREEN → `cargo test --workspace --all-features` →
`cargo fmt --all -- --check` →
`cargo clippy --workspace --all-targets --all-features -- -D warnings` →
`cargo build --workspace --all-features` → diff review → explicit-file commit and task mark.
No weakened checks or skipped failing tests. At M4 close, run each wire fuzz target
for 10 minutes and record Mac/Linux and cross-compile evidence, not substitute Pi claims.

### 12.5 Risks and mitigations

| Risk | Mitigation |
|---|---|
| New schema/import damages configuration | Contract first, disposable databases, non-destructive idempotent seeding; stop for destructive changes |
| Unique-name logging churn exceeds RAM or blocks DNS | Bounded intake/tables/batches, explicit drops, ID lifetime tests and allocation checks |
| CNAME inspection bypassed on cache hit or crosses clients | Store chain metadata, inspect against current snapshot on every answer, multi-client swap regressions |
| Routes reuse another upstream's cache/coalesced result | Route-isolation contract and identical-question/different-route tests before daemon wiring |
| HTTP/compile failure breaks active gravity | Last-good copies, candidate validation, atomic publication and continuous loopback queries |
| New dependencies break musl/TLS | ADR-006, approved features, static cross-build before M4 closes |
| Physical reference performance cannot be measured | Deferred hardware follow-up; label Mac/Linux numbers and make no Pi claims |

### 12.6 Deferred hardware validation

When a physical Pi Zero 2 W exists and Felix authorizes commands on it, resume the M3
runbook: link recorded, idle/1M-list RSS, startup, cache-hit/blocked loads and idle CPU.
This is outside this autonomous M4 run and is not an implemented/passing test.

## 13. M5 plan: Operable (Gate G5 passed)

> **Approved by Felix, with one condition: keep it small.** M5.1, the docs, is done and approved. It
> cut the plan from 21 tasks to 15 (§13.3). No code is written yet.

### 13.1 Goal and scope

Fenrir runs as a systemd service on port 53 and is managed entirely through its CLI, which talks to an
HTTP API in the daemon. Today, changing a list after the first start means editing SQLite by hand,
because the seed file is imported only once.

- **In scope:** crate `api`, the CLI, SIGHUP reload, the systemd unit.
- **Out of scope:** web UI, remote access to the API (use SSH), DHCP, any SQLite schema change.
- **No Pi needed.** The service is proven on a Debian ARM64 VM (OrbStack is installed). "Runs as a
  service on the Pi" and every Pi measurement stay deferred (§12.6).
- **Size limit:** the tasks add up to about 1,500 lines of Rust without tests; 1,800 is a hard stop.
  For comparison, the workspace has about 12,000 lines in `src/` today, inline tests included.

### 13.2 Gate G5 outcome (approved by Felix)

| # | Decision |
|---|---|
| G5-1 | On the same machine the CLI uses a token file, so `sudo fenrir …` needs no password |
| G5-2, G5-3 | **Password login dropped** after the docs review. Remote use goes through SSH |
| G5-4 | Reading needs the token too |
| G5-5 | The API listens on `127.0.0.1:8053` only. Without a remote login, there's no LAN option |
| G5-6 | Dependencies: `axum`, `serde_json`, and the `nix` feature `user` |
| G5-7 | Pausing blocking is in |

### 13.3 What M5.1 cut to keep it small

| Cut | Instead |
|---|---|
| About 20 REST routes with their own types | One `POST /api/edit` with one `Edit` enum. The store's types are the JSON types |
| Dropping root privileges after binding | `serve` refuses to run as root; the systemd unit never needs it |
| Readiness message to systemd | Not needed: DNS starts before any download |
| Reloading every setting | SIGHUP reloads `[upstream]` and `[blocking]`. The rest needs a restart |
| Offline `gravity update` | The daemon updates by itself and on request |
| Paging, error codes, separate `stats` and `status` | A row limit, plain messages, one overview |
| Finding the exact line in a list for `fenrir query` | The list's name, which the gravity file already knows |
| Password login, sessions and a LAN listener | SSH: `ssh pi sudo fenrir status` |

### 13.4 Problems found in the current code

1. **Edits would be undone.** The scheduled gravity update publishes a policy built from the state at
   startup, so a change made through the API would vanish at the next daily update. → M5.2
2. **The first start can fail for good. This is a bug today.** Without `gravity.bin`, `serve`
   downloads the lists *before* it opens port 53, and exits if one download fails. A Pi that uses
   itself as DNS server could never start. One dead list without a saved copy also fails every later
   update. → M5.3
3. **Routes are fixed at startup.** A route added at runtime would match in the policy but find no
   resolver. → M5.4

### 13.5 Task list

Full detail is in [`todo.md`](todo.md). Checkpoint letters continue from M4.

**Phase U: Live state**
- [x] M5.1 `SPEC-api.md`, ADR-009, amendments
- [x] M5.2 One owner for live state ⚠
- [x] M5.3 Start and update despite failing adlists
- [x] M5.4 Swap routes and upstreams while serving

**Phase V: API and first commands**
- [x] M5.5 API with the local token ⚠ (security)
- [x] M5.6 CLI: `status`, `allow` and `deny`

**Phase W: Management**
- [x] M5.7 CLI: adlists and `gravity update`
- [x] M5.8 CLI: groups, clients, records and routes
- [x] M5.9 `fenrir query`: why is this blocked?

**Phase X: Visibility**
- [x] M5.10 Numbers in `fenrir status`
- [x] M5.11 `fenrir log tail` and `log search`
- [x] M5.12 `fenrir blocking off --for 5m`

**Phase Y: Service**
- [x] M5.13 `check-config` and SIGHUP
- [x] M5.14 systemd unit and install guide
- [x] M5.15 VM run and M5 closeout

### 13.6 Dependency graph

```
M5.1 ── M5.2 ─┬─ M5.3 ─────────────────────┐
              ├─ M5.4 ───────────────┐     │                   ◆ U
              └─ M5.5 ── M5.6 ─┐     │     │                   ◆ V
      M5.6 ─┬─ M5.7 (+5.3) ─┬─ M5.9
            ├─ M5.8 (+5.4) ─┘                                  ◆ W
            ├─ M5.10 ── M5.11
            └─ M5.12                                           ◆ X
      M5.4 ── M5.13 ── M5.14 ── M5.15 (after all)              ◆ Y
```

### 13.7 Checkpoints

| Checkpoint | Tasks | Required evidence |
|---|---|---|
| U: Live state | 1–4 | Edits survive an update; a first start with dead lists serves DNS; route swap loses nothing |
| V: First commands | 5–6 | Rules managed on a running daemon; no route answers without a token |
| W: Management | 7–9 | Every managed entity can be changed while serving |
| X: Visibility | 10–12 | Status, tail and search match the queries sent |
| Y: M5 done | 13–15 | Service life cycle on the VM, benchmarks, fuzzing, static build, line count |

### 13.8 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| M5 grows past its purpose | High | The size limit above, checked at every checkpoint |
| A misbehaving local program slows DNS through the API, since both share one thread | Med | Limits from the first endpoint on (M5.5); measured in M5.15 |
| An edit is saved but not published, or the reverse | High | One owner, validate before saving, failure tests (M5.2) |
| A leaked or guessed token | Med | Loopback only, a 256-bit token, a test that walks every route |
| History search is slow on an SD card | Med | 5 s limit. An index would be a schema change, so ask first |

## 14. M7 plan: Encrypted upstream (Gate G7 passed: DoH only)

> **G7-6 picked DoH only.** M7.3 and M7.4 (DoT) and the `tls://` half of M7.5 are dropped. The text
> below keeps the original plan; [`todo.md`](todo.md) marks what was dropped.

### 14.1 Goal and scope

Queries from Fenrir to its upstream resolvers travel over DNS-over-TLS (DoT, RFC 7858, port
853) or DNS-over-HTTPS (DoH, RFC 8484, HTTP/2 on port 443), with the server's certificate
checked. The ISP can no longer read or change them. Quad9 still sees them.

- **In scope:** new crate `encrypted-upstream`, config, padding, closing plaintext leaks.
- **Out of scope:** serving DoT/DoH to clients, DNS-over-QUIC, discovering encrypted resolvers
  automatically (DDR), encrypting conditional routes. Home routers don't speak DoT, so
  `*.fritz.box` queries to the router stay plaintext **inside the LAN**.
- **Order:** after M5. It reuses M5.4's upstream swap, M5.10's status and M5.15's VM.
- **Keep it small,** like M5. M7.1 sets a size limit and cuts what isn't needed.

### 14.2 Gate G7: decisions for Felix

| # | Question | Recommendation |
|---|---|---|
| G7-1 | If the encrypted connection fails, fall back to plaintext? | **Never.** Clients get SERVFAIL and the CLI says why. A silent fallback would let anyone who blocks port 853 read everything (RFC 8310 calls this the strict profile) |
| G7-2 | What is the default upstream after M7? | DoT to Quad9. Plaintext stays available when configured. **This changes D2's default**, so decide it at Checkpoint AA, with the numbers |
| G7-3 | How is it written in the config? | `"9.9.9.9"` stays plaintext; `"tls://9.9.9.9#dns.quad9.net"`; `"https://dns.quad9.net/dns-query#9.9.9.9"`. The IP is required, so Fenrir never needs DNS to find its DNS server |
| G7-4 | New direct dependencies | `tokio-rustls` (listed in SPEC §3) without defaults, feature `tls12`; `rustls-platform-verifier` for the system's trusted certificates. Both are already in `Cargo.lock` through `reqwest` |
| G7-5 | Interface change | `UpstreamError` gains a `Tls` variant, so certificate problems show up as such instead of as I/O errors |
| G7-6 | Do we need both DoT and DoH? | **Start with DoH only.** The HTTP client already in the project handles connection reuse, parallel queries and certificates, so the hand-written connection code (M7.4) goes away. DoT can follow if you want to learn it. If yes, G7-2's default becomes DoH |

### 14.3 Traps this plan handles

1. **Handshake longer than the timeout.** The per-attempt timeout adapts to the measured
   round-trip time and can drop to 200 ms. A reused connection answers in one round trip, but a
   new one needs about three. If each timed-out attempt killed its handshake, a slow link could
   never reconnect. → The connection lives in its own task and outlives the attempt (M7.4).
2. **Servers close idle connections.** The next query then hits a dead connection. That isn't an
   upstream failure: retry once on a new connection without counting it against the upstream's
   health (M7.4).
3. **Wrong clock after boot.** A Pi has no battery-backed clock. If its time is too far off,
   certificates look invalid, so DNS fails, so the time server's name can't be resolved, so the
   clock is never fixed. → M7.8 settles and tests a way out.
4. **Plaintext leaks elsewhere.** Adlist downloads look up their hostnames through the system
   resolver, which may be the router. → M7.8 sends those lookups through Fenrir's own upstream.
5. **Message length gives names away.** Encrypted queries are padded to 128-byte steps (RFC
   8467). Padding in replies is removed before caching, because plaintext clients shouldn't get
   it and it would waste cache space (M7.2).
6. **DoH answers may already be old.** HTTP caches add an `Age` header, which has to be
   subtracted from the TTLs (RFC 8484 §5.1) (M7.6).

### 14.4 Task list

**Phase Z: DoT**
- [x] M7.1 `SPEC-encrypted-upstream.md`, ADR-010, amendments
- [x] M7.2 dns-wire: pad queries, remove padding from replies
- ~~M7.3 DoT: one verified exchange ⚠ (security)~~ (dropped, G7-6)
- ~~M7.4 DoT: connection reuse and pipelining ⚠~~ (dropped, G7-6)
- ~~M7.5 Daemon: `tls://` upstreams~~ (merged into M7.7)

**Phase AA: DoH and leaks**
- [x] M7.6 DoH transport
- [x] M7.7 Daemon: `https://` upstreams, protocol in stats
- [x] M7.8 Close plaintext leaks, survive a wrong clock

**Phase AB: Close M7**
- [x] M7.9 Packet capture and live checks on the VM
- [x] M7.10 M7 closeout

### 14.5 Dependency graph

```
M7.1 ─┬─ M7.2 ─────────┐
      └─ M7.3 ── M7.4 ─┴─ M7.5 (+M5.4, M5.10)                  ◆ Z
         M7.3 ── M7.6 (+M7.2) ── M7.7 (+M7.5) ── M7.8           ◆ AA
                                 M7.8 ── M7.9 ── M7.10          ◆ AB
```

M7.2 is independent of M7.3–M7.4, and M7.6 of M7.4.

### 14.6 Checkpoints

| Checkpoint | Tasks | Required evidence |
|---|---|---|
| Z: DoT | 1–5 | `dig` answered over DoT; a wrong certificate gives SERVFAIL and **zero** plaintext packets |
| AA: DoH, no leaks | 6–8 | Same for DoH; adlist lookups go through the encrypted upstream; wrong-clock boot recovers. Felix decides G7-2 |
| AB: M7 done | 9–10 | `tcpdump` on the VM shows only 853/443 to the internet; latency numbers; fuzzing; static build |

### 14.7 Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Certificate checks accidentally weakened | High | No "skip verification" option exists. Tests: unknown CA, wrong name, expired, plaintext server on the TLS port |
| Pipelining gives a client someone else's answer | High | Match both ID and question (as today); a reply that matches no waiter is dropped and counted; property test with shuffled replies |
| Extra latency after idle periods | Med | Reuse, TLS session resumption, measured in M7.10. No keep-alive timer (SPEC §7.1.5) |
| No trusted certificates on a minimal Linux | Med | Clear startup error naming `ca-certificates`; checked on the VM |
| Some networks block port 853 | Low | DoH on 443 is the documented alternative |
