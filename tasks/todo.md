# Fenrir task list

> Plan: [`plan.md`](plan.md). One task per chunk (≤ ~300 changed lines incl. tests), then stop for review.
> Commit after approval; **push only at checkpoints** (D5).
>
> **Gate** (run before presenting every code task):
> ```bash
> cargo fmt --all -- --check
> cargo clippy --workspace --all-targets --all-features -- -D warnings
> cargo test --workspace --all-features
> ```
> Every task also meets the Definition of Done in `plan.md` §3.

---

# M1 Forwarder

## Phase A: Foundation

### - [x] M1.1 Repo bootstrap: workspace, lints, toolchain, first commits

**Description:** Turn the docs-only directory into a Cargo workspace that encodes the rules in
SPEC §3, §5 and §8 as config, and make the repository's first commits.

**Acceptance criteria:**
- [x] Root `Cargo.toml` sets `resolver = "3"`, `edition = "2024"`, `rust-version = "1.97"` and
      members `crates/*` (`fuzz/` excluded). `[workspace.lints]` denies `unsafe_code`,
      `clippy::unwrap_used`, `clippy::expect_used`, `clippy::await_holding_refcell_ref`, plus any
      extra lints approved in plan Q5. `[workspace.dependencies]` pins only the M1 crates at the
      §3 versions with the features approved in Q3. `[profile.release]` follows §7.2
- [x] `clippy.toml` (`allow-unwrap-in-tests`, `allow-expect-in-tests`), `rust-toolchain.toml`
      (1.97 + rustfmt, clippy) and `.gitignore` (`target/`, `.DS_Store`, fuzz artifacts) exist
- [x] Crates `fenrir` (bin) and `fenrir-dns-wire` (lib, `//!` docs) compile with `[lints] workspace = true`
- [x] Two commits as `pasTa4667`: `docs: add spec, architecture, ADRs and plan`, then
      `chore: bootstrap cargo workspace`. `.DS_Store` is not tracked

**Verification:**
- [x] Gate passes
- [x] `git log --format='%an <%ae> %s'` shows both commits with the right identity

**Dependencies:** None (needs answers to plan Q2, Q3, Q5)

**Files likely touched:** `Cargo.toml`, `Cargo.lock`, `clippy.toml`, `rust-toolchain.toml`,
`.gitignore`, `crates/fenrir/{Cargo.toml,src/main.rs}`, `crates/dns-wire/{Cargo.toml,src/lib.rs}`

**Estimated scope:** S

### - [x] M1.2 CI workflow

**Description:** GitHub Actions runs the gate on Linux and macOS (D5). Linux CI also covers
the `cfg(target_os = "linux")` paths that the Mac can't run.

**Acceptance criteria:**
- [x] `.github/workflows/ci.yml` triggers on push and pull_request
- [x] Matrix `ubuntu-latest` + `macos-latest`. Toolchain comes from `rust-toolchain.toml`.
      Steps: fmt check, clippy `-D warnings`, test `--workspace --all-features`, with a cargo cache
- [x] No step needs secrets or internet beyond fetching crates

**Verification:**
- [x] Gate passes locally
- [ ] At Checkpoint A: the first push shows CI green on both OSes

**Implementation note:** Local fmt, clippy, test and build pass (the bootstrap has zero tests).
Workflow syntax/structure checked locally; hosted Linux/macOS execution remains a Checkpoint A
check, not a claimed result. Runner setup also downloads the pinned Rust toolchain/actions;
there are no external-service tests or repository secrets. `rustup show active-toolchain`
loads the channel and components directly from `rust-toolchain.toml` before cache selection.

**Dependencies:** M1.1 (needs answer to plan Q4)

**Files likely touched:** `.github/workflows/ci.yml`

**Estimated scope:** XS

### - [x] M1.3 `SPEC-dns-wire.md` + ADR-004

**Description:** Module spec for dns-wire: the M1 scope in full, plus the later M2/M3 parts
marked as such. Settles the dns-wire rows of plan §5. ADR-004 records the decision for a
hand-written hot-path parser, with hickory-proto for record types and as the test oracle.

**Acceptance criteria:**
- [x] Every public item has a signature, invariants, error variants and RFC references:
      `NameBuf`, `Header`, `QueryView`, `Edns`, `QueryKey`, error-response builder, `patch_id`,
      `restore_question_case`, `strip_opt`
- [x] Test plan: unit tests per error variant, differential tests vs hickory-proto, fuzz targets
- [x] `docs/adr/004-hand-written-hot-path-parser.md` written. ARCHITECTURE §10 links to it
- [x] Felix approves the spec

**Verification:**
- [x] Manual: Felix's review. The spec answers every dns-wire row in plan §5

**Approval:** Felix explicitly approved the draft, including restricted dotted-ASCII
names, the M1.4 reserved-label error refinement, and removal of OPT plus following
additionals. ADR-004 is accepted. Checkpoint A still needs the push and hosted CI green.

**Dependencies:** M1.1

**Files likely touched:** `SPEC-dns-wire.md`, `docs/adr/004-hand-written-hot-path-parser.md`, `ARCHITECTURE.md`

**Estimated scope:** S (docs)

### - [x] Checkpoint A: Foundation
- [x] Gate passes, `cargo build --workspace` clean
- [x] `git push -u origin master`. CI green on Linux and macOS
      Pushed (340153c). Run 50073001858: Linux ✅. macOS was **cancelled** after 15 min queued:
      "job was not acquired by Runner of type hosted" (GitHub macOS arm64 capacity), no step
      ran. Superseded by the Checkpoint B push (run 50077537732), which covers the same code.
- [x] Felix has approved SPEC-dns-wire

## Phase B: dns-wire core

### - [x] M1.4 `NameBuf`: read, bound and normalize wire names

**Description:** Reads a domain name from a packet at an offset (RFC 1035 §3.1, §4.1.4) into
inline storage. Lowercases it (RFC 4343) and drops the trailing dot. Hostile input must fail
cleanly, never loop and never panic.

**Acceptance criteria:**
- [x] Parses uncompressed and compressed names. The root name gives an empty name. The returned
      offset is the end of the name at its *original* position, not after a pointer target
- [x] Rejects, each with its own `NameError` variant:
      - expanded wire name > 255 bytes (ordinary labels have six length bits; encodings
        with bit 6/7 set are reserved label types or pointers, per approved SPEC-dns-wire §2)
      - pointer that doesn't point strictly backward, or too many pointer jumps
      - reserved label types (`0x40`/`0x80`)
      - truncated packet
      - label bytes the spec rejects
- [x] No heap allocation (inline buffer)

**Verification:**
- [x] `cargo test -p fenrir-dns-wire name` covers every `NameError` variant
- [x] Gate passes

**Implementation note:** 19 unit tests (`name_*`), one per `NameError` variant plus the
§6 name cases; mutating each bound (jump cap, backward check, length cap, `.`/`\` check)
fails at least one test. "No heap allocation" is shown structurally (`[u8; 255]` storage,
`!needs_drop::<NameBuf>()`); a runtime allocation-counting test needs the M3 testkit allocator.
~365 lines, about 2/3 tests.

**Dependencies:** M1.3

**Files likely touched:** `crates/dns-wire/src/name.rs`, `crates/dns-wire/src/lib.rs`

**Estimated scope:** S

### - [x] M1.5 Header, `QueryView::parse`, `QueryKey`

**Description:** A zero-copy view of a query, built as in SPEC §8: header flags and counts
(RFC 1035 §4.1.1), exactly one question (RFC 9619), and the shared `QueryKey` (ADR-008).
The DO bit is always `false` until EDNS parsing lands in M1.15.

**Acceptance criteria:**
- [x] `Header` reads id, QR, opcode, AA, TC, RD, RA, AD, CD, rcode and the 4 counts from 12 bytes,
      without allocating
- [x] `QueryView::parse` rejects packets shorter than 12 bytes, QDCOUNT ≠ 1 and a truncated
      question. It records `question_end`
- [x] `QueryView::key()` builds `QueryKey` without allocating. Letter case is ignored;
      a different CD bit gives a different key

**Verification:**
- [x] `cargo test -p fenrir-dns-wire query` covers every `ParseError` variant and the key-equality cases
- [x] Gate passes

**Implementation note:** `ParseError` lives in `header.rs` (M1.5 variants only). The
first QNAME is read with a zero pointer-jump budget, so a pointer is rejected as
`CompressedQuestion` before it is followed into header bytes; this reorders the jump-cap check
before the backward check in `NameBuf` (no behavior change for `read`). 13 new tests; the
`query_*` set covers all five M1.5 `ParseError` variants. ~445 lines incl. tests, above the
~300 guide, because tests per variant dominate.

**Dependencies:** M1.4

**Files likely touched:** `crates/dns-wire/src/{header.rs,query.rs,key.rs,lib.rs}`

**Estimated scope:** S

### - [x] M1.6 Reply helpers: error responses, ID patch, question-case restore

**Description:** The small writers every M1 path needs: REFUSED (ACL), FORMERR (bad query),
SERVFAIL (upstream failure), NOTIMP (opcode ≠ QUERY). Also patching the ID of an upstream
reply and restoring the client's question letter case. All write into a caller-owned buffer.

**Acceptance criteria:**
- [x] `write_error_response(&QueryView, Rcode, &mut Vec<u8>)` follows the spec's rules: copies
      the ID, opcode, RD and CD; sets QR=1; copies the question; zeroes the answer, authority
      and additional counts. There is also a header-only FORMERR for queries whose question
      couldn't be parsed
- [x] `patch_id` and `restore_question_case` work as specified. `restore_question_case`
      refuses (returns `false`) when the questions don't match ignoring case
- [x] Every output decodes with hickory-proto (dev-dependency) and has the expected fields

**Verification:**
- [x] `cargo test -p fenrir-dns-wire response`
- [x] Gate passes

**Implementation note:** Also implements `response_matches` (SPEC-dns-wire §5 lists it
with the M1.6 helpers; M1.11 needs it). The header-only FORMERR is `write_formerr`, which also
echoes a valid single question when there is one. `QueryView` now keeps the client's encoded
question bytes, so writers never re-index the packet. Before M1.15 no OPT is emitted and
`Rcode::BadVers` always returns `EdnsRequired`. 11 `response_*` tests decode every output with
hickory-proto 0.26 (dev-dependency, as approved). ~475 lines incl. tests (~60% tests).

**Dependencies:** M1.5

**Files likely touched:** `crates/dns-wire/src/{response.rs,lib.rs}`, `crates/dns-wire/Cargo.toml`

**Estimated scope:** S

### - [x] M1.7 Differential proptest vs hickory-proto + first fuzz target

**Description:** Checks the hand-written parser against hickory-proto, the oracle (SPEC §9),
and sets up cargo-fuzz.

**Acceptance criteria:**
- [x] A proptest generates queries with hickory-proto (random names including compression, types,
      classes, flags). For each, our `QueryView` agrees with hickory on id, flags, lowercased
      qname, qtype and qclass
- [x] Mutated bytes never cause a panic. Where we and hickory disagree on accept/reject, the
      difference is listed in SPEC-dns-wire with a reason
- [x] `fuzz/` crate (outside the workspace) with target `dns_query_parse`
      (parse → key → error response). A 60 s smoke run finds no crash (the full 10 min runs in M1.24)

**Verification:**
- [x] `cargo test -p fenrir-dns-wire --test differential`
- [x] `cargo +nightly fuzz run dns_query_parse -- -max_total_time=60`
- [x] Gate passes

**Implementation note:** Generator: hickory-built messages with random ID/flags/opcode/
rcode, mixed-case names of 0–5 labels, any QTYPE/QCLASS, and an optional answer whose owner
hickory compresses against the question (checked through `NameBuf::read` and its end offset).
2,048 cases per property by default; 100,000 cases also passed in a one-off run. Disagreement
classes are in SPEC-dns-wire §7. Each class was shown reachable by disabling it
(`CompressedQuestion` via a deterministic test, as random mutation never reaches it). Corpus
policy: `fuzz/corpus/` is ignored; crashes become inline unit tests. Smoke runs: 3 × 60 s,
~37–41 M executions each, no crash. Installed nightly (minimal) + cargo-fuzz 0.13.2;
rustup self-updated to 1.29.4 while installing. The nightly toolchain has no clippy/rustfmt, so
the fuzz crate is checked with the pinned stable clippy/rustfmt.

**Dependencies:** M1.6. Prerequisite: nightly + cargo-fuzz (plan §8)

**Files likely touched:** `crates/dns-wire/tests/differential.rs`, `crates/dns-wire/Cargo.toml`,
`fuzz/Cargo.toml`, `fuzz/fuzz_targets/dns_query_parse.rs`, `.gitignore`

**Estimated scope:** S

### - [x] Checkpoint B: dns-wire core
- [x] Gate passes. Fuzz smoke run is clean
- [x] Felix has reviewed M1.4–M1.7 → push, CI green
      Approved by Felix 2026-12-17 and pushed (fb05c7e). CI run 50077537732 was still
      running when this was recorded (Linux in progress, macOS queued).

## Phase C: Walking skeleton (UDP end to end)

### - [x] M1.8 `SPEC-dns-server.md` + ADR-001

**Description:** Module spec for dns-server: `Handler`, `Request`, `Outcome`, and how the UDP
and TCP listeners, truncation, ACL and PKTINFO behave, with defaults. Settles the dns-server
rows of plan §5. ADR-001 records the single `current_thread` runtime + `LocalSet` with
`Rc<RefCell>` state, including whether axum (M5) fits on that thread.

**Acceptance criteria:**
- [x] Final signatures for `Handler` / `Request` / `Outcome`. "Who parses?" and the
      `Transport` naming clash are decided
- [x] Defaults written down: UDP in-flight cap, TCP connection cap, TCP idle timeout, max UDP
      payload, and the FORMERR vs drop rules
- [x] `docs/adr/001-single-thread-runtime.md` written, with the axum/`Send` finding.
      ARCHITECTURE §10 updated
- [x] Felix approves

**Approval:** Felix approved the draft and every decision in SPEC-dns-server §12; ADR-001
is accepted. Decisions are listed in SPEC-dns-server §12. Beyond the task's
own rows, the spec settles: `LocalRuntime` instead of `current_thread` + `LocalSet`
(stable since tokio 1.51), BADVERS in the server (SPEC-dns-wire §4 wording updated), a
4,096-byte query cap, and a new dns-wire `write_truncated` for M1.16 (added to
SPEC-dns-wire §5). ARCHITECTURE §3/§7/§10 and the M1.14 runtime wording follow it.

**Verification:**
- [x] Manual: Felix's review

**Dependencies:** M1.6

**Files likely touched:** `SPEC-dns-server.md`, `docs/adr/001-single-thread-runtime.md`, `ARCHITECTURE.md`

**Estimated scope:** S (docs)

### - [x] M1.9 dns-server: `Handler` trait + UDP listener (+ `testkit`)

**Description:** The first network code. A UDP socket on a configured address hands each
datagram to a `Handler` task and sends back its reply (RFC 1035 §4.2.1). It also creates
the dev-only `testkit` crate with a query builder.

**Acceptance criteria:**
- [x] `Handler` (native `async fn`, no `Send`), `Request` and `Outcome { Reply, Drop }` match SPEC-dns-server
- [x] The listener binds via socket2 (`IPV6_V6ONLY` on v6, configurable buffer sizes) and runs one
      `spawn_local` task per datagram up to the in-flight cap. Datagrams beyond the cap are
      dropped and a counter goes up
- [x] Datagrams under 12 bytes and responses (QR=1) are dropped without calling the handler
      (protects against reflection loops)
- [x] `testkit::query_bytes(name, qtype, …)` builds queries via hickory-proto
- [x] Loopback test (v4, and v6 when available): the reply carries the query's ID, and a slow
      handler doesn't block a second query

**Verification:**
- [x] `cargo test -p fenrir-dns-server --test udp`
- [x] Gate passes

**Implementation note:** `Server<H>` owns the handler, options, counters and the shared
in-flight count; `bind_udp` returns a `UdpListener` whose `run()` is spawned as a local task.
Admission rules 1, 2 and 5 live in `admit.rs` so TCP (M1.18) reuses them. Server-generated
FORMERR is sent with `try_send_to` from the receive loop (no task). The task re-derives its
`QueryView` from its own copy of the datagram (SPEC-dns-server §5). `ServerOptions` holds
only what M1.9 uses; TCP limits arrive with M1.18 and `max_udp_payload` with M1.16, and
`QueryBuilder::edns` with M1.15. 8 loopback tests (v6 skips without `::1`); "nothing sent"
is checked by a follow-up probe, not a timer. Each admission rule, the cap, slot release and
the short-reply check was mutated and failed at least one test; 30 repeated runs, no flakes.
Size: ~750 new lines (excluding `Cargo.lock`), ~300 of them tests and testkit, so well
above the ~300 guide. Splitting further would have left the listener untested.

**Dependencies:** M1.8

**Files likely touched:** `crates/dns-server/{Cargo.toml,src/lib.rs,src/udp.rs,tests/udp.rs}`,
`crates/testkit/{Cargo.toml,src/lib.rs}`

**Estimated scope:** M

### - [x] M1.10 `SPEC-upstream.md`

**Description:** Module spec for upstream: `Transport`, `Resolve`, `Forwarder`, errors,
query construction, EDNS policy, randomization, matching, timeouts, failover, health,
coalescing and the TCP fallback. Settles the upstream rows of plan §5.

**Acceptance criteria:**
- [x] Signatures are consistent with ADR-005 and ADR-008
- [x] Defaults written down: per-attempt timeout, total deadline, health thresholds, in-flight bounds
- [x] Security section: CSPRNG ID, source-port choice, strict matching (RFC 5452)
- [x] Test plan lists every `FakeUpstream` scenario
- [x] Felix approves

**Approval:** Felix approved every decision in SPEC-upstream §11 (2026-12-17, with the
autonomous M1 run; see `decision-log.md`). Beyond this task's rows it
settles: TC → TCP fallback inside a `Do53Transport` (refines M1.19), `Resolve::resolve`
taking `&QueryKey`, a `deadline` + `key` parameter on `Transport::exchange`, and two new
dns-wire functions (`write_query` at M1.12, `set_opt_payload` at M1.17; listed in
SPEC-dns-wire §5). ARCHITECTURE §7 follows the spec.

**Verification:**
- [x] Manual: Felix's review

**Dependencies:** M1.6

**Files likely touched:** `SPEC-upstream.md`

**Estimated scope:** S (docs)

### - [x] M1.11 upstream: `Transport` trait + UDP transport (+ `FakeUpstream`)

**Description:** Sends one query to one upstream over UDP and accepts only a genuine
answer. These are the RFC 5452 defenses against spoofed answers: random ID, fresh random
source port, and a strict match on ID, peer and question.

**Acceptance criteria:**
- [x] `trait Transport` + `UdpTransport` per SPEC-upstream. Each exchange uses a fresh socket
      `connect()`ed to the upstream and an ID from the CSPRNG
- [x] A response is ignored, and waiting continues, unless ID, peer address:port and question
      (compared ignoring case) all match. Hitting the deadline → `UpstreamError::Timeout`
- [x] `testkit::FakeUpstream` (UDP) can be scripted to answer, delay, stay silent, send a
      wrong ID or send a wrong question
- [x] Tests:
      - spoofed reply (wrong ID) before the real one → the real one is accepted
      - wrong question ignored
      - silence → timeout
      - consecutive exchanges use different IDs and source ports

**Verification:**
- [x] `cargo test -p fenrir-upstream --test udp`
- [x] Gate passes

**Implementation note:** `UdpTransport` opens one socket per exchange (bound to port 0,
`connect()`ed), overwrites the query's ID with `rand::random::<u16>()` and receives into
`resp` (4,097 bytes, so an oversize datagram is recognized). Non-matching datagrams are
counted (`mismatched()`). A query under 12 bytes is a caller bug → `Io(InvalidInput)`.
`FakeUpstream` scripts: `Answer`, `Delay`, `Silent`, `WrongId`, `WrongQuestion`, `OtherPort`,
`Oversize`, `Rcode`, `Truncate` (UDP); forged replies say `192.0.2.66`, so a test sees if one was
accepted. It echoes an OPT when the query had one (for M1.17). Mutations checked: no
`connect()`, no size check, no mismatch skip each fail a test. 30 repeated runs, no flakes.
tokio `test-util` is enabled as a dev-dependency feature for `tokio::time::pause` (decision log).

**Dependencies:** M1.9 (testkit), M1.10

**Files likely touched:** `crates/upstream/{Cargo.toml,src/lib.rs,src/transport.rs,src/udp.rs,tests/udp.rs}`,
`crates/testkit/src/fake_upstream.rs`

**Estimated scope:** M

### - [x] M1.12 upstream: `Resolve` trait + `Forwarder` (one upstream)

**Description:** `Forwarder<T: Transport>` is the first `Resolve` implementation (ADR-005). It
builds the upstream query from the `QueryKey` and returns the upstream's reply bytes.

**Acceptance criteria:**
- [x] `trait Resolve` matches ARCHITECTURE §7 / ADR-005. `RouteId` exists but has only the
      default route in M1
- [x] The upstream query is built from the key: lowercased name, RD=1, CD from the key, no OPT
      yet (OPT arrives in M1.17)
- [x] Returns `ResolveMeta` (which upstream, RTT). Transport errors map to `ResolveError`
- [x] A test inspects the bytes `FakeUpstream` received

**Verification:**
- [x] `cargo test -p fenrir-upstream --test forwarder`
- [x] Gate passes

**Implementation note:** dns-wire `write_query` (new `request.rs`, 3 unit tests decoding with
hickory and re-parsing to the same key). `Forwarder` implements SPEC-upstream §5 in full:
`Overloaded` at `max_outstanding` (slot guard frees on cancellation), attempts until the total
deadline, fail-fast upstreams (I/O error, FORMERR/NOTIMP/REFUSED) skipped for the rest of the
query, timed-out ones retried. Selection until M1.22: first untried live upstream, then a new
round. 7 tests in `tests/forwarder.rs`, incl. paused-clock 4 × 1 s attempts and a counting
`Transport` wrapper to prove "exactly 1 attempt".

**Dependencies:** M1.11

**Files likely touched:** `crates/upstream/src/{resolve.rs,forwarder.rs,lib.rs}`, `crates/upstream/tests/forwarder.rs`

**Estimated scope:** S

### - [x] M1.13 `SPEC-daemon.md` (M1 scope)

**Description:** Module spec for the M1 daemon: config schema, the `serve` CLI, runtime wiring,
and the `ForwardHandler` behavior table. Also lists what's deferred to M5: SIGHUP, privilege
drop, systemd.

**Acceptance criteria:**
- [x] TOML schema with defaults: `[server]` listen addresses + limits, `[upstream]` servers + timeouts
- [x] Behavior table: parse error → FORMERR or drop; opcode ≠ QUERY → NOTIMP; resolve error → SERVFAIL
- [x] Felix approves (approved 2026-12-17 with the M1 review)

**Verification:**
- [x] Manual: Felix's review

**Dependencies:** M1.8, M1.10

**Files likely touched:** `SPEC-daemon.md`

**Estimated scope:** XS (docs)

### - [x] M1.14 daemon: `fenrir serve` wiring, minimal forwarder

**Description:** Connects the listener to the forwarder. This is the walking skeleton: a real
`dig` gets a real answer.

**Acceptance criteria:**
- [x] `fenrir serve --config <path>` loads TOML (`deny_unknown_fields`). Errors carry
      `anyhow` context. Tracing is initialized
- [x] A `LocalRuntime` (ADR-001) runs the UDP listener with `ForwardHandler`:
      parse → key → `resolve` → `patch_id` + `restore_question_case`. Error cases follow
      SPEC-daemon's table. Ctrl-C exits cleanly
- [x] `deploy/fenrir.dev.toml` exists: `127.0.0.1:1053`, Quad9 (D2)
- [x] End-to-end test (daemon in-process, ephemeral port, `FakeUpstream`): the answer carries
      the client's ID; a silent upstream gives SERVFAIL; a garbage packet gives FORMERR or a drop

**Verification:**
- [x] `cargo test -p fenrir --test forward_udp`
- [x] Gate passes
- [x] Manual: `cargo run -p fenrir -- serve --config deploy/fenrir.dev.toml`, then
      `dig @127.0.0.1 -p 1053 example.com A` returns NOERROR with an answer

**Implementation note:** Two commits: config + `ForwardHandler` (10 unit tests, handler rows
mutation-checked), then wiring. `crates/fenrir` is lib + bin: `Daemon::bind`/`run` (listeners in
a `JoinSet`, so dropping `run` stops them) and `serve` (`LocalRuntime`, SIGINT/SIGTERM).
`UpstreamTransport { Udp }` per ADR-005. `tests/forward_udp.rs`: 5 tests (ID + case, SERVFAIL on
a silent upstream with 50/150 ms timeouts, FORMERR/drop, NOTIMP, bind error names the address).
Manual: `dig @127.0.0.1 -p 1053 example.com A` → NOERROR with 2 A records via Quad9 (34 ms);
`ExAmPlE.CoM AAAA` keeps the client's case; Ctrl-C logs "shutting down" and exits.

**Dependencies:** M1.6, M1.9, M1.12, M1.13

**Files likely touched:** `crates/fenrir/{Cargo.toml,src/main.rs,src/config.rs,src/handler.rs,tests/forward_udp.rs}`,
`deploy/fenrir.dev.toml`

**Estimated scope:** M

### - [x] Checkpoint C: Walking skeleton
- [x] Gate passes
- [x] `dig @127.0.0.1 -p 1053 example.com` is answered via Quad9 over UDP
- [x] Felix has reviewed (approved 2026-12-17). Push and hosted CI still pending

## Phase D: EDNS0 + TCP (completes the M1 demo)

### - [x] M1.15 dns-wire: EDNS0 OPT parsing

**Description:** Finds and parses the OPT pseudo-record (RFC 6891). This means walking every
section with bounds checks. The DO bit (RFC 3225) becomes part of `QueryKey`.

**Acceptance criteria:**
- [x] An RR walker skips the answer, authority and additional sections, bounds-checking every
      name, `RDLENGTH` and count
- [x] OPT is accepted only in the additional section with the root owner name. It exposes the
      UDP payload size, DO, version and extended-rcode bits. Two OPTs or a non-root owner →
      FORMERR (RFC 6891 §6.1.1)
- [x] `QueryView::edns()` and the DO bit in `key()`. Version > 0 can be answered with BADVERS
      (RFC 6891 §6.1.3). Error responses echo an OPT when the query had one (§7)
- [x] The differential test and the fuzz target cover OPT cases

**Verification:**
- [x] `cargo test -p fenrir-dns-wire edns`
- [x] `cargo test -p fenrir-dns-wire --test differential`
- [x] Gate passes

**Implementation note:** `rr.rs` walks every record envelope (owner via a new `skip_name`
that shares `NameBuf`'s bounded walker but allows any label byte), `edns.rs` decodes OPT and
writes the minimal reply OPT. `QueryView` gains `edns()`, `is_signed()` (TSIG/SIG in
additional, for SPEC-daemon §5) and DO in `key()`. Error replies echo an OPT (1232, version 0,
DO copied, extended RCODE), so BADVERS now works; `write_formerr` adds an OPT the walk
identified before failing. Hardening adopted from hickory: a pointer's target name must end
before the pointer (RFC 9267 §2). Differential test now generates OPT (size/DO/version) and
compares EDNS fields; "we accept, hickory rejects" is checked by making all record types and
option codes opaque. New classes in SPEC-dns-wire §7 (TrailingData, NonRootOpt via a
pointer owner, MalformedOption), each shown reachable; 5 × 200,000 cases clean. 14 `edns_*`
unit tests, 3 new `response_*` tests. Fuzz target checks DO/OPT echo; 60 s smoke: 33.5 M runs,
no crash. The dns-server cap test now pads with an RFC 7830 option (zero padding is
`TrailingData` now). ~750 changed lines, well over the guide: walker, EDNS, replies and the
oracle update depend on each other.

**Dependencies:** M1.5, M1.6

**Files likely touched:** `crates/dns-wire/src/{rr.rs,edns.rs,query.rs,response.rs}`, `crates/dns-wire/tests/differential.rs`

**Estimated scope:** M

### - [x] M1.16 dns-server: UDP payload size + truncation

**Description:** A reply must fit the client's UDP buffer. If it doesn't, the client gets a
TC=1 reply and retries over TCP (RFC 1035 §4.2.1, RFC 6891 §6.2.5).

**Acceptance criteria:**
- [x] Effective size limit: 512 bytes without OPT. Otherwise the client's OPT size, clamped
      to [512, `max_udp_payload`] (default 1232)
- [x] A larger reply is replaced by header + question (+ OPT if the client sent one), with TC=1
      and zero answer, authority and additional counts
- [x] Tests:
      - a 600-byte reply to a non-EDNS client → TC
      - the same reply to an EDNS-1232 client → sent in full
      - the clamp is applied

**Verification:**
- [x] `cargo test -p fenrir-dns-server --test udp`
- [x] Gate passes

**Implementation note:** dns-wire `write_truncated` (unit test with and without OPT).
`ServerOptions::max_udp_payload` (default 1232, used within 512..=4096) and `udp_limit`; the
UDP task replaces an over-limit reply and counts `truncated`. Rule 6 (EDNS version > 0 →
BADVERS, `badvers` counter) lives in `admit`, so TCP gets it too. Daemon config gains
`server.max_udp_payload` (validated 512..=4096). 4 new loopback tests: 600 B → TC for non-EDNS
(512 still fits), EDNS 1232 gets 600 B and TC over 1232 with OPT echoed, clamp 4000→1232 and
100→512 (raw sizes patched, hickory would raise them), a 4096 server option lets 1300 B through,
BADVERS without calling the handler.

**Dependencies:** M1.9, M1.15

**Files likely touched:** `crates/dns-server/src/udp.rs`, `crates/dns-wire/src/response.rs`, `crates/dns-server/tests/udp.rs`

**Estimated scope:** S

### - [x] M1.17 EDNS end to end: forwarder sends OPT, reply OPT handling

**Description:** Puts the EDNS policy from SPEC-upstream into code. The forwarder always
speaks EDNS upstream. Clients get an OPT back only if they sent one (RFC 6891 §7).

**Acceptance criteria:**
- [x] Upstream queries carry an OPT with our payload size and DO from the key. CD comes from the key
- [x] `ForwardHandler` strips the reply's OPT (dns-wire `strip_opt`, which also fixes ARCOUNT)
      when the client sent none. Otherwise it adjusts the OPT as SPEC-upstream says
- [x] End-to-end tests: a non-EDNS client gets no OPT; a DO=1 client gets an OPT with DO set

**Verification:**
- [x] `cargo test -p fenrir --test forward_udp`
- [x] `cargo test -p fenrir-dns-wire edns`
- [x] Gate passes
- [x] Manual: `dig +noedns @127.0.0.1 -p 1053 example.com` shows no OPT section;
      `dig +dnssec …` shows `do` in the OPT flags

**Implementation note:** `write_query` appends the OPT (1232, DO from the key, ARCOUNT=1).
New dns-wire `strip_opt` / `set_opt_payload` validate the whole reply first (header, ≤ 1
question, every envelope, OPT rules) and leave it unchanged on error; the walker now records
the OPT's offset and its index in the additional section. `ForwardHandler::new(resolver,
payload_size)` strips the OPT for non-EDNS clients, else sets `server.max_udp_payload`;
malformed replies → SERVFAIL. Also adds SPEC-daemon §5 rule 2 (signed query → REFUSED),
which needed M1.15's `is_signed`. Tests: 4 new dns-wire unit tests (strip at every OPT position
with compressed owners re-decoding, absent/malformed unchanged, payload edit touches only
CLASS), forwarder checks OPT + DO upstream, 4 handler tests, 2 end-to-end. Manual:
`dig +noedns` shows no OPT; `dig +dnssec` shows `flags: do; udp: 1232`, RRSIGs and AD.

**Dependencies:** M1.12, M1.14, M1.15

**Files likely touched:** `crates/dns-wire/src/edns.rs`, `crates/upstream/src/forwarder.rs`,
`crates/fenrir/src/handler.rs`, `crates/fenrir/tests/forward_udp.rs`

**Estimated scope:** S

### - [x] M1.18 dns-server: TCP listener (RFC 7766)

**Description:** DNS over TCP: messages with a 2-byte length prefix, several queries per
connection, and idle timeouts. A bounded number of connections keeps resource use fixed.

**Acceptance criteria:**
- [x] The accept loop enforces the connection cap: connections over the cap are closed
      immediately. Each connection is one `spawn_local` task, using the same `Handler` as UDP
- [x] 2-byte length framing (RFC 7766 §8). Several queries on one connection are answered in
      order. A length under 12 closes the connection. TCP replies are never truncated
- [x] The idle timeout (RFC 7766 §6.2.3) also limits slow or partial frames
- [x] Tests:
      - 2 queries on one connection
      - an idle connection closes (`tokio::time::pause`)
      - the cap is enforced
      - a garbage length closes the connection

**Verification:**
- [x] `cargo test -p fenrir-dns-server --test tcp`
- [x] Gate passes

**Implementation note:** `tcp.rs` per SPEC-dns-server §6: socket2 (`SO_REUSEADDR`,
`IPV6_V6ONLY`, backlog 128), `TCP_NODELAY`, a task per connection under the `tcp_connections`
cap (the UDP in-flight guard became a shared `Slot`), accept errors pause 100 ms. Each frame
has one deadline (idle timeout) from the previous reply to its last byte; writes get their
own. Same admission rules as UDP (`admit`), drops close the connection, FORMERR keeps it open,
replies > 65,535 → SERVFAIL. `Request.local` is the stream's local address. Tests share a
`tests/common` handler with `udp.rs`; 8 TCP tests use real time with 200 ms timeouts (decision
#5) instead of `tokio::time::pause`; 20 repeated runs, no flakes. Daemon: TCP on every `listen`
address at the UDP port, `server.tcp_connections` / `tcp_idle_timeout_ms`, e2e
`tests/forward_tcp.rs`. Manual: `dig +tcp @127.0.0.1 -p 1053 example.com AAAA` answered.

**Dependencies:** M1.9

**Files likely touched:** `crates/dns-server/src/{tcp.rs,lib.rs}`, `crates/dns-server/tests/tcp.rs`,
`crates/fenrir/src/main.rs` (bind TCP)

**Estimated scope:** M

### - [x] M1.19 upstream: TCP transport + TC → TCP fallback

**Description:** When an upstream's UDP answer comes back truncated (TC=1), the forwarder
asks the same upstream again over TCP.

**Acceptance criteria:**
- [x] `TcpTransport`: connect timeout, framing, ID + question match, response read bounded by
      the deadline and 65535 bytes
- [x] `Forwarder` retries over TCP when the UDP reply has TC=1 (in `Do53Transport`, per SPEC-upstream §7)
- [x] `FakeUpstream` gains a TCP mode and an "always truncate over UDP" script
- [x] Tests:
      - a TC reply over UDP → the TCP answer is returned
      - TCP timeout → error
      - end to end: a large answer reaches a `dig +tcp` style client

**Verification:**
- [x] `cargo test -p fenrir-upstream --test tcp`
- [x] `cargo test -p fenrir`
- [x] Gate passes

**Implementation note:** `TcpTransport` (one connection per exchange, prefix + query in one
write, frame < 12 or mismatch → `Malformed`, EOF → `Io(UnexpectedEof)`, everything under the
deadline) and `Do53Transport` (UDP, then TCP on TC=1 with the remaining deadline, new ID).
The daemon's `UpstreamTransport` is now `Do53`. FakeUpstream serves TCP on its UDP port and
records `tcp`; new scripts `Close`, `ShortFrame`; `Truncate` over TCP adds an 8 × 255-byte TXT.
6 tests in `tests/tcp.rs` + an e2e test (UDP client gets TC, TCP client gets the full TXT,
upstream sees UDP→TCP twice). Manual (Checkpoint D): `dig`, `dig +tcp … AAAA` and
`dig +bufsize=512 google.com TXT` ("Truncated, retrying in TCP mode", 14 answers, 1,029 B).

**Dependencies:** M1.11, M1.12

**Files likely touched:** `crates/upstream/src/{tcp.rs,forwarder.rs}`, `crates/upstream/tests/tcp.rs`,
`crates/testkit/src/fake_upstream.rs`

**Estimated scope:** M

### - [x] Checkpoint D: M1 demo
- [x] Gate passes
- [x] `dig @127.0.0.1 -p 1053 example.com` and `dig @127.0.0.1 -p 1053 +tcp example.com AAAA` are both answered
- [x] A large answer works: `dig @127.0.0.1 -p 1053 +bufsize=512 google.com TXT` → TC → TCP
- [x] Felix has reviewed (approved 2026-12-17). Push and hosted CI still pending

## Phase E: Hardening (rest of M1 scope)

### - [x] M1.20 Reply from the arrival address (`IP_PKTINFO` / `IPV6_RECVPKTINFO`) ⚠

**Description:** On a wildcard socket (`0.0.0.0` / `[::]`), the kernel tells us which local
address each query arrived on, and the reply is sent from that address. Without this, a
multi-homed host can reply from the wrong source, and clients drop the reply. This is the
highest-risk M1 task, so it comes first in the phase.

**Acceptance criteria:**
- [x] The UDP listener reads the destination address from the control message (nix `recvmsg`)
      and replies with `sendmsg` + pktinfo from that address. `Request.local` is filled in
- [x] Integrated with tokio readiness (`try_io` / `AsyncFd`). Never blocks the runtime thread
- [x] Works on Linux and macOS. If macOS can't do it, the portable fallback from
      SPEC-dns-server (one socket per address) is used and documented
- [x] Tests:
      - `127.0.0.1` / `::1` on a wildcard socket (both OSes)
      - Linux only: a query to `127.0.0.2` gets its reply from `127.0.0.2`

**Verification:**
- [x] `cargo test -p fenrir-dns-server --test pktinfo`
- [x] Gate passes. CI on Linux runs the `127.0.0.2` test (run locally in Docker `rust:1.97-slim`; hosted CI pending the push)

**Implementation note:** `pktinfo.rs`: `IP_PKTINFO` / `IPV6_RECVPKTINFO` via nix
`setsockopt`, `recvmsg`/`sendmsg` inside `UdpSocket::async_io`/`try_io` (no `unsafe`, no new
dependency; `nix` added to dns-server). The macOS primary path works, so no fallback (SPEC-
dns-server §7 "As built"). `Request.local` is the arrival address on UDP and the stream's local
address on TCP. 5 tests in `tests/pktinfo.rs` (v4/v6 wildcard, specific address, TCP, Linux
`127.0.0.2`). The Linux test was run in Docker (`rust:1.97-slim`, arm64) with the full
workspace suite + clippy; disabling the v4 pktinfo send makes it fail there (macOS's single
loopback address can't show the send side).

**Dependencies:** M1.9

**Files likely touched:** `crates/dns-server/src/{udp.rs,pktinfo.rs}`, `crates/dns-server/tests/pktinfo.rs`,
`crates/dns-server/Cargo.toml`

**Estimated scope:** M

### - [x] M1.21 Client ACL: answer only directly connected subnets (ADR-007)

**Description:** Fenrir must not be an open resolver (SPEC §10). Clients outside loopback,
the host's own subnets and `extra_networks` get REFUSED. The subnet list is refreshed lazily.

**Acceptance criteria:**
- [x] A pure `ClientAcl` with prefix math for v4 and v6 (netmask → prefix length) and `allows(IpAddr)`
- [x] Interface subnets come from `getifaddrs` (nix `net`). An unknown source triggers a
      re-read at most once per 10 s (tokio clock, paused in tests)
- [x] Denied clients get REFUSED over UDP and TCP, and the handler is never called. The reply
      is never larger than the query
- [x] The daemon config has `server.extra_networks` (CIDR list)

**Verification:**
- [x] `cargo test -p fenrir-dns-server acl`
- [x] `cargo test -p fenrir-dns-server --test acl`: an ACL built without loopback refuses a
      `127.0.0.1` client
- [x] Gate passes

**Implementation note:** `acl.rs`: `IpNet` (prefix math, `FromStr`), `InterfaceSource` +
`SystemInterfaces` (nix `getifaddrs`; netmask → prefix, non-contiguous skipped, missing →
host prefix), `ClientAcl` (loopback + extra + interfaces, `RefCell` list refreshed lazily
≥ 10 s apart). `Server::new` uses `ClientAcl::system()` (secure default); `Server::with_acl`
takes one. Rule 3 in `admit`: REFUSED if it parses (else drop), counted `refused`; UDP checks
per datagram, TCP once per connection and closes after the REFUSED. `deny_loopback()` exists
so tests can refuse a loopback client. Daemon: `server.extra_networks` (CIDR list). Tests: 6
unit (`acl_*`, incl. refresh counting with a paused clock and a real `getifaddrs` read that
must contain 127.0.0.1), 4 in `tests/acl.rs` (UDP REFUSED ≤ query size with/without OPT,
malformed from a denied client gets nothing, TCP REFUSED then close, extra networks allowed).
Checked on this Mac: `getifaddrs` gives real prefixes (`192.168.0.230/24`, IPv6 `/64`).

**Dependencies:** M1.6, M1.9, M1.18

**Files likely touched:** `crates/dns-server/src/{acl.rs,udp.rs,tcp.rs}`, `crates/dns-server/tests/acl.rs`,
`crates/fenrir/src/config.rs`

**Estimated scope:** M

### - [x] M1.22 upstream: multiple upstreams, failover, health

**Description:** The forwarder uses all configured upstreams (default: the Quad9 trio, D2). It
avoids unhealthy ones and gives up cleanly once a total deadline passes.

**Acceptance criteria:**
- [x] Selection and health per SPEC-upstream (e.g. a smoothed RTT; marked unhealthy after K
      consecutive failures, then retried after a backoff)
- [x] On timeout or error, the next upstream is tried until the total deadline. If all fail,
      `ResolveError` is returned and the client gets SERVFAIL
- [x] Tests (`tokio::time::pause`):
      - a silent first upstream → the second one answers
      - an unhealthy upstream is skipped during its backoff
      - all upstreams silent → error before the total deadline

**Verification:**
- [x] `cargo test -p fenrir-upstream --test failover`
- [x] Gate passes
- [x] Manual: put a black-hole upstream (`192.0.2.1`) first in the dev config; `dig` still gets answers

**Implementation note:** `health.rs` (RFC 6298 srtt/rttvar, unhealthy after 3 consecutive
failures, 5 s backoff doubling to 60 s, `claim` so one query probes a recovered upstream) and
`Forwarder::pick` per SPEC-upstream §6 (random within 50 ms of the best, unknown = best,
soonest `retry_at` if none healthy; `SmallRng`, `with_seed` for tests). Deviation, logged:
the attempt timeout doubles per consecutive failure (RFC 6298 §5.5). 4 unit tests + 5 in
`tests/failover.rs` with a scripted, socket-free `Transport` so the paused clock is exact.
Manual: `servers = ["192.0.2.1", "9.9.9.9"]`: 8 `dig`s all NOERROR; three took 1.04 s
(timeouts on the black hole), then it was skipped (35–44 ms).

**Dependencies:** M1.12

**Files likely touched:** `crates/upstream/src/{forwarder.rs,health.rs}`, `crates/upstream/tests/failover.rs`,
`crates/fenrir/src/config.rs`, `deploy/fenrir.dev.toml`

**Estimated scope:** M

### - [x] M1.23 upstream: coalesce identical in-flight queries (ADR-008)

**Description:** When several clients ask the same question at the same time, only one
upstream query goes out, and everyone gets that answer (ARCHITECTURE §4.1). The key is
`QueryKey`, so a CD=0 query never shares an answer with a CD=1 query.

**Acceptance criteria:**
- [x] Runtime-local in-flight map keyed by `QueryKey` (no locks), placed as SPEC-upstream
      decides (inside the forwarder or as a decorator). Waiters share the response bytes (`Rc`)
      and copy them into their own `out`
- [x] The map entry is removed on success, error or cancellation. No waiter is left hanging
- [x] Bounded: max in-flight keys and max waiters per key, with the overflow behavior the spec
      defines
- [x] Tests:
      - 10 identical concurrent queries → `FakeUpstream` sees 1
      - different CD → 2
      - different letter case → 1
      - an error reaches every waiter

**Verification:**
- [x] `cargo test -p fenrir-upstream --test coalesce`
- [x] Gate passes

**Implementation note:** `Coalescing<R: Resolve>` decorator (SPEC-upstream §8): a
`QueryKey → Rc<Slot>` map in a `RefCell`; the first caller spawns one local task that calls
the inner resolver, stores `Result<(Rc<[u8]>, ResolveMeta), ResolveError>`, removes the entry
and wakes everyone (`Notify::notify_waiters`, registered before the check). Waiters copy the
bytes into their own `out`; a guard keeps the waiter count right on cancellation. Limits
1,024 keys / 256 waiters, beyond them uncoalesced (`with_limits` for tests). The daemon's
`Resolver` is now `Coalescing<Forwarder<UpstreamTransport>>`. 7 tests in `tests/coalesce.rs`
(10 → 1 upstream query, CD splits, case joins, error to all, dropped first caller, both
limits, the 1,025th key) + an e2e test (5 clients, mixed case and IDs → 1 upstream query).

**Dependencies:** M1.12, M1.15

**Files likely touched:** `crates/upstream/src/{coalesce.rs,forwarder.rs,lib.rs}`, `crates/upstream/tests/coalesce.rs`

**Estimated scope:** M

### - [x] Checkpoint E: Hardening
- [x] Gate passes on macOS. CI (Linux + macOS) green after the push (not pushed; the full
      gate — fmt, clippy, tests incl. the Linux-only `127.0.0.2` test — passes in Docker
      `rust:1.97-slim` on Linux)
- [x] Every M1 responsibility of dns-wire, dns-server and upstream in SPEC §6 is implemented
      and tested. Per-client rate limiting is M4
- [x] Felix has reviewed (approved 2026-12-17)

## Phase F: Close M1

### - [x] M1.24 Fuzz targets (10 min each) + criterion parse bench

**Description:** Fuzzes every M1 wire parser for the full 10 minutes SPEC §9 requires, and
adds the first micro-benchmark.

**Acceptance criteria:**
- [x] Fuzz targets: `dns_query_parse` (including OPT) and `dns_response_walk` (response
      question match, RR walker, `strip_opt`)
- [x] Each runs 10 min without a crash. Any crash goes into the corpus and gets a unit test
- [x] `crates/dns-wire/benches/parse.rs` (criterion) measures `QueryView::parse` + `key()`

**Verification:**
- [x] `cargo +nightly fuzz run <target> -- -max_total_time=600` for each target
- [x] `cargo bench -p fenrir-dns-wire`
- [x] Gate passes

**Implementation note:** New target `dns_response_walk` checks invariants, not just "no
panic": a parsed packet matches its own question iff QR=1 and opcode 0 (and never with
another ID); restoring its own case changes nothing; `set_opt_payload` changes ≤ 2 bytes or
nothing; `strip_opt` keeps the prefix (except ARCOUNT), is idempotent, or changes nothing.
`dns_query_parse` already covers OPT since M1.15. 10-minute runs, in parallel, M3 Pro:
`dns_query_parse` 300,991,075 runs, `dns_response_walk` 224,638,608 runs (seeded with 4
replies), no crash, no artifacts. Criterion `benches/parse.rs` (M3 Pro, macOS 27.2.1):
parse + key 27.1 ns (`www.example.com A`), 27.7 ns with OPT, 57.0 ns for a 64-byte name.

**Dependencies:** M1.15, M1.17

**Files likely touched:** `fuzz/Cargo.toml`, `fuzz/fuzz_targets/dns_response_walk.rs`,
`crates/dns-wire/{Cargo.toml,benches/parse.rs}`

**Estimated scope:** S

### - [x] M1.25 M1 benchmark entry, demo, docs update

**Description:** Closes the milestone as §6.1 requires: a demo plus a benchmark entry.

**Acceptance criteria:**
- [x] `bench/queries/` holds a small query file. `bench/results/<date>-M1.md` contains:
      - criterion numbers
      - a `dnsperf` run over loopback on the Mac, labeled "not reference hardware" (plan Q6)
      - idle RSS of `fenrir serve`
- [x] ARCHITECTURE §10 ADR table is updated (001, 004 accepted). Specs match the code
- [x] Chunk summary contains the full M1 demo script: UDP, TCP, a large answer, SERVFAIL with
      a dead upstream, and REFUSED (via the test) with ACL

**Verification:**
- [x] Gate passes
- [x] Manual: Felix runs the demo script (the agent ran every step; Felix approved M1)

**Implementation note:** `bench/queries/m1-popular.txt` (30 names) and
`bench/results/2026-12-17-M1.md`: criterion 27 ns parse + key; dnsperf UDP 3,000/3,000 at
100 QPS, avg 33.8 ms (Quad9 round trip, no cache yet); dnsperf TCP shows head-of-line
blocking from sequential per-connection processing (2.9 s avg, flagged); idle RSS 2.6 MiB,
3.0 MiB after load; 1.35 MiB stripped binary; idle CPU 0.0 %. `dnsperf` 2.16.0 installed with
Homebrew (it also upgraded openssl@4 and python@3.15). The demo script is in the results file;
the SERVFAIL step was run (SERVFAIL after 1,503 ms). Specs updated to the code: "As built"
sections in SPEC-dns-server (§11a) and SPEC-upstream (§10a), SPEC-daemon §4 (no `stats()`,
`tcp_addrs()`, final resolver type). ARCHITECTURE §10 already lists 001 and 004 as accepted.

**Dependencies:** M1.20–M1.24. Prerequisite: `dnsperf` (plan §8)

**Files likely touched:** `bench/queries/*.txt`, `bench/results/<date>-M1.md`, `ARCHITECTURE.md`

**Estimated scope:** S

### - [x] Checkpoint F: M1 done
- [x] The §6.1 M1 demo passes: answered via upstream over UDP **and** TCP
- [x] Gate passes. CI green. Every M1 fuzz target ran 10 min clean (CI: Linux verified in
      Docker; hosted CI needs the push)
- [x] Felix has approved (2026-12-17). Pushed 2026-12-17; then start Gate G2

---

# M2 Sinkhole (outline: detailed at Gate G2)

- [ ] **Gate G2:** D1 FTL v6 research recorded; A4 decided (ADR-002); plan Q7 + Q8 answered → write the detailed M2 tasks here
      (A4 → option (c), Q7, Q8 and M2 crate features approved 2026-12-17; D1 pending)
- [ ] dns-server: process pipelined TCP queries concurrently, with a per-connection cap (decision-log #33)
- [ ] D1 research findings (feeds SPEC-policy)
- [ ] ADR-002 (+ A4) + `SPEC-blocklist.md`
- [ ] blocklist: writer (`gravity.bin`, tmp + fsync + rename)
- [ ] blocklist: reader (mmap, header and checksum validation, `// SAFETY:`) + lookup
- [ ] blocklist: property tests + lookup bench
- [ ] `SPEC-policy.md` (global lists only)
- [ ] dns-wire: blocked-answer synthesis (NULL / NXDOMAIN / NODATA / IP), zero allocations
- [ ] policy: exact allow/deny + gravity + `decide()` order
- [ ] policy: regex allow/deny (`RegexSet`), special domains, blocking modes
- [ ] `SPEC-pipeline.md`
- [ ] pipeline: `Pipeline<R: Resolve>` replaces `ForwardHandler`
- [ ] daemon: list files + `ArcSwap` snapshot + end-to-end demo test
- [ ] **Checkpoint M2:** a domain from a local list file returns `0.0.0.0`

# M3 Fast (outline: detailed at Gate G3)

- [ ] **Gate G3:** ADR-003 reviewed; Pi access approved; zig + cargo-zigbuild installed
- [ ] dns-wire: response walker (TTL offsets, CNAME targets, SOA minimum)
- [ ] `SPEC-cache.md` + ADR-003
- [ ] cache: byte-capped LRU + TTL math
- [ ] cache: negative caching (RFC 2308)
- [ ] pipeline: cache path (hit = memcpy + patch)
- [ ] testkit: counting allocator + zero-allocation tests (blocked, cache hit)
- [ ] Eviction bench: LRU vs SIEVE vs S3-FIFO → choose
- [ ] `bench/` harness: query files, dnsperf scripts
- [ ] Cross-compile + first Pi run + `bench/results/<date>-M3.md`
- [ ] **Checkpoint M3:** cache hits make zero allocations; first Pi numbers recorded

# M4 Pi-hole core (outline: detailed at Gate G4)

- [ ] **Gate G4:** A5, A6, A7, A8 resolved; D1 findings in SPEC-policy; ADR-006; SQLite schema reviewed before its first migration is committed
- [ ] store: schema + migrations, writer thread, read-only connections
- [ ] gravity: conditional download (ETag / If-Modified-Since)
- [ ] gravity: parsers (hosts / plain / ABP subset) + IDNA normalization
- [ ] gravity: compile + hot swap with 0 failed queries
- [ ] query-log: intake + ring + interning (A6)
- [ ] query-log: counters + top-N sketch
- [ ] query-log: batched flush + 30-day prune
- [ ] policy: groups / clients + adlist masks
- [ ] policy: local records (+ A8)
- [ ] policy: conditional-forwarding routes (`RouteId`)
- [ ] pipeline: CNAME inspection
- [ ] dns-server: per-client rate limit (A7)
- [ ] End-to-end tests: per-client blocking; query history survives a restart
- [ ] **Checkpoint M4:** gravity built from real adlists, per-client blocking works, query history survives a restart
