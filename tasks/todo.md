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
- [x] Felix has reviewed (approved 2026-12-17). Pushed with M1 (Checkpoint F)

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
- [x] Felix has reviewed (approved 2026-12-17). Pushed with M1 (Checkpoint F)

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
- [x] Gate passes on macOS. CI (Linux + macOS) green after the push (pushed with M1; the full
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

# M2 Sinkhole

> Gate G2 passed 2026-12-17 (plan §10.1). The demo: a domain from a local list file returns
> `0.0.0.0`. The semantics come from SPEC §1.2, checked against Pi-hole FTL v6.9 (D1).
> **Implemented in the autonomous run of 2026-12-17**: every task done, checkpoints G–J
> reached; approved by Felix and pushed 2026-12-18 (daaf701).

- [x] **Gate G2:** D1 FTL v6 research recorded (`docs/research/D1-ftl-v6.md`); A4 → option (c);
      Q7, Q8, the M2 crate features and D1's seven decisions approved (2026-12-17)

## Phase G: TCP pipelining

### - [x] M2.1 dns-server: concurrent pipelined TCP queries

**Description:** RFC 7766 §6.2.1.1 says servers SHOULD process pipelined queries concurrently,
and they MAY reply out of order. M1 handles a connection's queries one at a time, so `dnsperf
-m tcp` averaged 2.9 s per query (decision-log #33). With this task, a connection reads ahead,
runs up to a per-connection cap of queries at once, and writes each reply as soon as it's ready.

**Acceptance criteria:**
- [x] SPEC-dns-server decision 5 and §6 are updated to the approved direction, settling the
      M2.1 row of plan §10.5: the cap, out-of-order replies, one writer at a time, and the
      idle-timeout and EOF rules
- [x] Reading pauses while the cap is reached (backpressure, no unbounded buffering). Replies
      are always whole frames, never interleaved
- [x] Each query still goes through `admit` and the same `Handler`. A handler `Drop` sends
      nothing for that query and keeps the connection open
- [x] EOF from the client lets in-flight queries finish and their replies go out. A write error
      or the idle timeout cancels every query on that connection. The idle timeout doesn't fire
      while a query is in flight
- [x] The global `tcp_connections` cap is unchanged, so total in-flight work is bounded by
      connections × per-connection cap. No new crate
- [x] Tests:
      - a slow first query and a fast second one → the second reply arrives first
      - with cap N, query N+1 doesn't start until one finishes
      - 50 pipelined queries → 50 whole, matching replies
      - 3 queries followed by a half-close → 3 replies
      - a slow query outlives the idle timeout without the connection closing

**Verification:**
- [x] `cargo test -p fenrir-dns-server --test tcp`, run 20 times without a flake
- [x] Gate passes
- [x] Manual: rerun the M1 `dnsperf -m tcp` load against the dev daemon. The average should be
      close to UDP's (~34 ms). Record it as an addendum in `bench/results/2026-12-17-M1.md`

**Implementation note:** `tcp_queries_per_connection` (default 16) lives in
`ServerOptions` only, not in `fenrir.toml` (decision-log #36). A fixed `2 + 4096`-byte
reassembly buffer makes reading cancel-safe inside `select!`; queries run in a `JoinSet`
(aborted when the connection closes); the connection task is the only writer. 20 runs of
`--test tcp`, no flakes. dnsperf `-m tcp -Q 50`: avg 32.4 ms (M1: 2.89 s), addendum in
`bench/results/2026-12-17-M1.md`.

**Dependencies:** None (builds on M1.18)

**Files likely touched:** `crates/dns-server/src/tcp.rs`, `crates/dns-server/tests/tcp.rs`,
`SPEC-dns-server.md`, `crates/fenrir/src/config.rs` (if the cap is configurable),
`bench/results/2026-12-17-M1.md`

**Estimated scope:** M. If it grows past ~300 lines, split it: spec + read/write split with a cap
of 1 first, then concurrency.

### - [x] Checkpoint G: TCP pipelining
- [x] Gate passes. `dnsperf -m tcp` shows no head-of-line blocking (32.4 ms avg)
- [x] Linux: the M2.1 TCP tests pass in Docker (checked at Checkpoint H)
- [x] Felix has reviewed → push: approved by Felix 2026-12-18 and pushed with M2 (daaf701)

## Phase H: Blocklist

### - [x] M2.2 ADR-002 + `SPEC-blocklist.md`

**Description:** Records the `gravity.bin` format (ARCHITECTURE §5.2, as amended at Gate G2)
as ADR-002, and specifies the `blocklist` crate's API, errors and tests. Felix reviews both
before any blocklist code is written.

**Acceptance criteria:**
- [x] ADR-002:
      - **Context:** 1M domains on a 512 MB Pi.
      - **Decision:** a hashed, sorted, memory-mapped struct-of-arrays file. Two seeds (exact
        entries and ABP suffix entries), the header flag, and allow lists through snapshot masks.
      - **Alternatives:** `HashSet<String>`, FST, Bloom filter, and A4 options (a) and (b).
      - **Consequences:** no names in the file, a false-match rate of ≈ 5·10⁻¹⁴, the only
        `unsafe`, and updates by rename only (SIGBUS).
- [x] SPEC-blocklist:
      - the byte layout with alignment, endianness and checksum
      - the builder's input (normalized name, kind exact/suffix, adlist id), dedupe and set merging
      - the writer (tmp → fsync → rename → fsync of the directory)
      - the reader's validation order and its typed errors
      - the lookup API (the OR of every matching adlist set)
      - limits, the `// SAFETY:` argument, and the test and bench plan
- [x] Settles the blocklist rows of plan §10.5. ARCHITECTURE §10 links ADR-002

**Verification:**
- [x] Felix approves both documents

**Implementation note:** Written and accepted under Felix's blanket approval (decision-log #39). Settles: seeds A/B, 1,024 adlists (W stored in a new header field at offset 36), 65,536 sets, checksum on every open, `OpenError::NotFound`, `lookup` → `AdlistSet` by value, builder takes normalized names. ARCHITECTURE §5.2 gained the W field and the padding.

**Dependencies:** Gate G2

**Files likely touched:** `docs/adr/002-gravity-file.md`, `SPEC-blocklist.md`, `ARCHITECTURE.md`

**Estimated scope:** S (docs)

### - [x] M2.3 blocklist: builder + atomic writer

**Description:** Creates the `fenrir-blocklist` crate. The builder collects entries of the form
(name, kind, adlist), merges duplicates into adlist sets and sorts them. It then writes
`gravity.bin` in a way that never lets a reader see a half-written file.

**Acceptance criteria:**
- [x] New crate `fenrir-blocklist` with `//!` docs covering hashing, struct-of-arrays and why
      the file is memory-mapped. Workspace dependencies `xxhash-rust` (`xxh3`) and `memmap2` are
      added at the SPEC §3 versions
- [x] Builder:
      - one hash added from several adlists becomes one entry whose set holds all their bits
      - identical sets share one set id
      - passing the adlist limit or the set-id limit gives a typed error
- [x] Writer: `gravity.bin.tmp` → write → fsync → rename → fsync of the directory. On any
      error, the old file is untouched and the tmp file is removed
- [x] The header follows SPEC-blocklist. The suffix flag is set exactly when there's a suffix
      entry. The file ends with an xxh3 checksum. The output is byte-for-byte the same
      whatever order the input came in
- [x] Tests:
      - golden bytes for a 3-entry file
      - shuffled input gives identical output
      - dedupe and set merging
      - each limit error
      - a failed write (read-only directory) leaves the old file intact

**Verification:**
- [x] `cargo test -p fenrir-blocklist`
- [x] Gate passes

**Implementation note:** New crate `fenrir-blocklist` (`set.rs` AdlistId/AdlistSet, `format.rs` layout constants, `build.rs` builder + `write_atomic`). xxhash-rust 0.8 (`xxh3`) added; memmap2 waits for M2.4, its first user. Golden test pins both seeds' hash values. The 65,536-set limit is tested for real (65,537 adlist pairs), not with a lowered test limit. 13 unit tests.

**Dependencies:** M2.2

**Files likely touched:** `Cargo.toml`, `crates/blocklist/{Cargo.toml,src/lib.rs,src/format.rs,src/build.rs}`

**Estimated scope:** M

### - [x] M2.4 blocklist: mmap reader + lookup ⚠

**Description:** Opens `gravity.bin` with `mmap`, validates it, and answers "which adlists
contain this name?" with a binary search, walking the suffixes when the file has ABP entries.
This task holds the project's only `unsafe` (SPEC §8): mapping the file.

**Acceptance criteria:**
- [x] `Blocklist::open(path)` checks, in order: size, magic, version, hash id, that N and M fit
      the file exactly, alignment, then the checksum. Each check has its own error variant.
      A missing file is its own error, so the daemon can decide what it means
- [x] `Blocklist::empty()` exists for "no gravity yet". `from_bytes` shares all validation, so
      tests don't need files
- [x] The only `unsafe` is `Mmap::map`. `#[allow(unsafe_code)]` covers just that function,
      with a `// SAFETY:` comment: the file is opened read-only, is only ever replaced by
      rename, and is never truncated in place
- [x] Lookup:
      - an exact lookup (seed A) first
      - then, only if the flag is set, every suffix, including the name itself (seed B)
      - the result is the OR of all matching sets
      - no allocation and no unchecked indexing
- [x] Tests:
      - `||example.com^` matches `example.com` and `a.b.example.com`, but not
        `notexample.com` or `com`
      - an exact entry doesn't match subdomains
      - two matching entries OR their bits
      - with the flag clear, no suffix lookups happen
      - every corruption (a flipped byte, truncation, wrong version, N too large) gives its
        own error and never a panic

**Verification:**
- [x] `cargo test -p fenrir-blocklist`
- [x] Gate passes. CI covers Linux after Checkpoint H

**Implementation note:** `read.rs`: `Blocklist` over `Mmap` / `Vec<u8>` / nothing, the validation order of SPEC-blocklist §5, binary search with `get` reads only, `#![deny(clippy::indexing_slicing)]` for the whole crate (decision-log #42). A test flips every byte of a small file to 4 values: rejected or harmless, never a panic. Another replaces the file by rename while it's mapped. Linux mmap: checked in Docker at Checkpoint H.

**Dependencies:** M2.3

**Files likely touched:** `crates/blocklist/src/{read.rs,lookup.rs,lib.rs}`

**Estimated scope:** M

### - [x] M2.5 blocklist: property tests + lookup bench

**Description:** Shows that the builder and the reader agree with a simple model for any input,
and measures lookup speed at 1M entries.

**Acceptance criteria:**
- [x] proptest: random (name, kind, adlist) entries → build → open. For random query names,
      `lookup` equals a `HashMap` model of the exact and suffix rules. No false negatives
- [x] proptest: `from_bytes` never panics on arbitrary bytes, or on valid files with random
      byte flips
- [x] criterion `benches/lookup.rs` with 1M synthetic entries: an exact hit, a miss, and a miss
      that walks 5 suffixes. The file size is reported (expected ≈ 10 MB)

**Verification:**
- [x] `cargo test -p fenrir-blocklist`
- [x] `cargo bench -p fenrir-blocklist`. Numbers go in the task note for M2.15
- [x] Gate passes

**Implementation note:** `tests/model.rs`: 3 proptests (lookups = HashMap model over a 5-label alphabet so suffixes overlap; arbitrary bytes; valid files with up to 8 random byte flips). `benches/lookup.rs`, 1M entries in 50 adlists on the Mac (M-series, not reference hardware): exact hit 23.5 ns, miss 22.5 ns (exact-only file); exact hit 92.9 ns and 5-suffix miss 133.7 ns when the file has suffix entries; file 10,000,472 B (9.5 MiB); build 128 ms. For M2.15.

**Dependencies:** M2.4

**Files likely touched:** `crates/blocklist/{Cargo.toml,tests/model.rs,benches/lookup.rs}`

**Estimated scope:** S

### - [x] Checkpoint H: Blocklist
- [x] Gate passes. A 1M-entry `gravity.bin` builds, opens and answers correctly (bench, M2.5)
- [x] Linux: `fenrir-blocklist` and `fenrir-dns-server` tests pass in Docker (`rust:1.97-slim`)
- [x] Felix has reviewed → push: approved by Felix 2026-12-18 and pushed with M2 (daaf701)

## Phase I: Blocked answers + policy

### - [x] M2.6 `SPEC-policy.md` + SPEC-dns-wire amendment (blocked answers)

**Description:** Specifies the `policy` crate for M2 (global lists only) using D1's verified
semantics, plus the blocked-answer builders that `dns-wire` gains. Felix reviews both before
any code is written.

**Acceptance criteria:**
- [x] SPEC-policy:
      - SPEC §1.2 steps 1–7 as the `decide()` contract
      - the M2 contents of `PolicySnapshot`: exact allow/deny, the regex sets,
        `Arc<Blocklist>`, adlist `block_mask` and `allow_mask`, special-domain switches,
        the blocking mode, and the enabled flag
      - the `Decision` and `BlockReason` types and the reply types
      - `PolicyBuilder` and its errors (bad regex, back-reference, `;` option, bad domain)
      - a "Pi-hole parity" section that lists the differences
- [x] SPEC-dns-wire, a new section on blocked answers:
      - the builder API and its answer kinds: NXDOMAIN, NODATA, REFUSED, and address records
        for A/AAAA/ANY
      - header rules: RA=1, AD=0, AA only with addresses, RD/CD copied, the question echoed
        in the client's letter case
      - TTL, no SOA, the OPT echo and Extended DNS Error (code 15 + text, `none` / `code` / `text`)
      - size bounds
- [x] Settles the policy and dns-wire rows of plan §10.5

**Verification:**
- [x] Felix approves both

**Implementation note:** Written and used under the blanket approval (decision-log #45–#48). SPEC-policy settles: `client` kept in `decide`; exact lists `HashSet<Box<str>>`; IP-mode family mismatch → NODATA (+ `force4`/`force6`); regex limits 1,000 / 8 MiB / 2 MiB, one bad entry fails the build; reply selection is a separate `blocked_answer(reason, qtype, local)`. SPEC-dns-wire §5a: `BlockedAnswer` lives in dns-wire, QCLASS ≠ IN → NODATA, OPT payload = caller's `max_udp_payload`. §5b adds `NameBuf::from_text` with its own `TextNameError`.

**Dependencies:** M2.2 (the `Blocklist` API)

**Files likely touched:** `SPEC-policy.md`, `SPEC-dns-wire.md`

**Estimated scope:** S (docs)

### - [x] M2.7 dns-wire: blocked-answer synthesis

**Description:** Builds the reply to a blocked query directly in the output buffer: NXDOMAIN,
NODATA, REFUSED, or address records. Which one a query gets is decided by policy (M2.11).
This task only builds the bytes.

**Acceptance criteria:**
- [x] Per the SPEC-dns-wire amendment:
      - the header bits, and the question echoed exactly as the client sent it
      - A → one A record, AAAA → one AAAA record, ANY → both (when both addresses are given)
      - answer names point to the question (`0xC00C`), with the caller's TTL
      - NXDOMAIN and NODATA carry no SOA
- [x] Writes only into the caller's cleared, reused `out`. No other allocation
- [x] Tests:
      - every answer kind × qtype (A, AAAA, ANY, TXT, HTTPS)
      - hickory-proto parses every reply and agrees on rcode, flags, records and TTLs
      - a mixed-case question is echoed byte for byte

**Verification:**
- [x] `cargo test -p fenrir-dns-wire blocked`
- [x] Gate passes

**Implementation note:** `blocked.rs`: `BlockedAnswer`, `BlockedReply { answer, ttl, payload_size }`, `write_blocked`. The OPT echo (payload + DO) is already here so no commit ever answers an EDNS query without one; M2.8 adds the EDE option. `tests/blocked.rs`: 7 tests, 6 answer kinds × 5 qtypes decoded by hickory, CH class, 253-byte name < 512 B.

**Dependencies:** M2.6

**Files likely touched:** `crates/dns-wire/src/{blocked.rs,lib.rs}`

**Estimated scope:** M

### - [x] M2.8 dns-wire: EDNS + Extended DNS Error in blocked replies

**Description:** When the client sent EDNS, a blocked reply carries an OPT record with an
Extended DNS Error (RFC 8914) saying why it was blocked: code 15 "Blocked" plus a short text.

**Acceptance criteria:**
- [x] An OPT is added only if the query had one: our payload size, DO copied, version 0
- [x] The EDE option has code 15, with the INFO-TEXT `gravity`, `denylist`, `regex` or
      `special` according to the `none` / `code` / `text` setting
- [x] Tests:
      - with and without a client OPT
      - each setting
      - hickory parses the EDE code and text
      - DO is echoed

**Verification:**
- [x] `cargo test -p fenrir-dns-wire`
- [x] Gate passes. Checked by hand with `dig` in M2.14 (`EDE: 15 (Blocked): (gravity)`)

**Implementation note:** `Ede { info_code, text: &'static str }` (not `Ede<'a>`: every text is a constant; SPEC-dns-wire §5a updated), `EDE_BLOCKED`, `BlockedReply.ede`. The `none`/`code`/`text` setting maps to `None` / `text: ""` / the reason text in the pipeline. 3 more tests (10 in `tests/blocked.rs`); hickory decodes EDE as an unknown option, so the tests check its raw bytes.

**Dependencies:** M2.7

**Files likely touched:** `crates/dns-wire/src/{blocked.rs,edns.rs}`

**Estimated scope:** S

### - [x] M2.9 policy: snapshot, exact lists, gravity and antigravity

**Description:** Creates the `fenrir-policy` crate: an immutable snapshot that answers "forward
or block, and why?" for M2's global lists. This task covers the exact allow and deny lists, and
gravity with its allow lists.

**Acceptance criteria:**
- [x] `PolicySnapshot::decide` per SPEC-policy. This task covers these steps: exact allow →
      exact deny → antigravity → gravity. M2.10 and M2.11 add their steps in the right places
- [x] `PolicyBuilder` builds the exact lists from normalized names and rejects invalid names
      with typed errors
- [x] Gravity is `Arc<Blocklist>` plus `block_mask` and `allow_mask` (A4 option c). Every
      adlist is enabled for every client in M2
- [x] `Decision` records the source that matched, for stats and for the EDE text
- [x] Tests (table-driven, in D1 order):
      - exact allow beats exact deny and gravity
      - exact deny beats antigravity
      - antigravity beats gravity
      - `@@||d^` allows subdomains, and `||d^` blocks them
      - a name in no list is forwarded
      - an empty blocklist works

**Verification:**
- [x] `cargo test -p fenrir-policy`
- [x] Gate passes

**Implementation note:** New crate `fenrir-policy` (`snapshot.rs`, `build.rs`) plus the dns-wire prerequisite `NameBuf::from_text` (own commit). `ForwardReason`/`BlockReason` get their remaining variants in M2.10/M2.11. `tests/decide.rs`: one fixture table in D1 order (11 names), no-gravity, bad names, EDE texts, `Send + Sync`.

**Dependencies:** M2.4, M2.6

**Files likely touched:** `Cargo.toml`, `crates/policy/{Cargo.toml,src/lib.rs,src/snapshot.rs,src/build.rs}`

**Estimated scope:** M

### - [x] M2.10 policy: regex allow/deny

**Description:** Adds the regex lists: regex allow right after exact allow, and regex deny last
(SPEC §1.2 steps 2 and 7). Patterns are compiled once into a `RegexSet` when the snapshot is
built.

**Acceptance criteria:**
- [x] `regex` is added (default features, approved). There's one case-insensitive `RegexSet`
      per list. The lowest-index match is reported, which is Pi-hole's "first in list order"
- [x] These are rejected when the snapshot is built, with an error that names the entry:
      - syntax errors
      - back-references
      - `;` options (the message says they're planned for M4)
      - sets over the size limit (`RegexSetBuilder::size_limit`)
- [x] Tests:
      - the wildcard `(^|\.)example\.com$` matches the apex and subdomains
      - uppercase patterns match
      - regex allow beats exact deny and gravity
      - antigravity beats regex deny
      - the first-match index is reported
      - each rejection
      - a corpus of widely used community regexes compiles and matches as expected

**Verification:**
- [x] `cargo test -p fenrir-policy regex`
- [x] Gate passes

**Implementation note:** `regex.rs`: `RegexList` = `RegexSet` + per-pattern `Regex` (first index only on a hit, decision-log #48). Patterns are checked when added (`;` → `RegexOption`, `\\1`–`\\9` → `BackReference`, syntax → `BadRegex`), limits at `build` (1,000 per list, 8 MiB / 2 MiB). Corpus: 8 community regexes (Pi-hole docs, mmotti) with expected hits and misses; the `[[:space:]]` POSIX class works in Rust regex.

**Dependencies:** M2.9

**Files likely touched:** `Cargo.toml`, `crates/policy/src/{regex.rs,snapshot.rs,build.rs}`

**Estimated scope:** M

### - [x] M2.11 policy: special domains, blocking switch, reply selection

**Description:** Adds step 1 (blocking switched off) and step 3 (special domains), and maps
every block decision to the reply the client gets, using the blocking-mode table in SPEC §1.2.

**Acceptance criteria:**
- [x] Special domains per SPEC §1.2:
      - `use-application-dns.net`, A and AAAA only → NXDOMAIN
      - the iCloud Private Relay pair → NXDOMAIN
      - `resolver.arpa` and its subdomains → NODATA, matched at a label boundary
      - each one can be switched off, allow entries override them, and blocking off disables them
- [x] Reply selection: special domains force their own reply. Otherwise the mode
      (`NULL` / `IP` / `IP-NODATA-AAAA` / `NXDOMAIN` / `NODATA`) decides per qtype. `IP` uses
      the arrival address unless a fixed one is configured. A family mismatch is handled as
      SPEC-policy decides
- [x] Tests:
      - every row of the SPEC §1.2 mode table
      - each special domain, including its qtype rule and `notresolver.arpa`
      - each switch, and allow overriding a special domain
      - with blocking off, everything is forwarded

**Verification:**
- [x] `cargo test -p fenrir-policy`
- [x] Gate passes

**Implementation note:** `special.rs` (`SpecialDomain`, `SpecialDomains`), `reply.rs` (`BlockingMode`, `EdeSetting`, `ReplySettings` with `ede_for`, so the pipeline maps the EDE setting in one call). `decide` gains step 1 and step 3; `blocked_answer` applies the mode table. `tests/reply.rs`: 7 tests (5 modes × 5 qtypes, IP over v4/v6 and forced, 11 special-domain rows incl. `notresolver.arpa`, each switch, allow vs special vs deny, blocking off, EDE).

**Dependencies:** M2.10, M2.7 (the answer-kind type)

**Files likely touched:** `crates/policy/src/{special.rs,reply.rs,snapshot.rs}`

**Estimated scope:** M

### - [x] Checkpoint I: Blocked answers + policy
- [x] Gate passes. `decide()` follows SPEC §1.2 step by step, and every blocked reply shape is tested
- [x] Felix has reviewed → push: approved by Felix 2026-12-18 and pushed with M2 (daaf701)

## Phase J: Pipeline + daemon

### - [x] M2.12 `SPEC-pipeline.md` + SPEC-daemon amendment (M2 config)

**Description:** Specifies the `pipeline` crate (M2 scope), which replaces the daemon's
`ForwardHandler`, and the M2 config the daemon reads.

**Acceptance criteria:**
- [x] SPEC-pipeline:
      - `Pipeline<R: Resolve>` implements `Handler`. It holds `Arc<ArcSwap<PolicySnapshot>>`,
        the resolver, the event sink and the reply settings
      - the per-query flow: load the snapshot → decide → synthesize or resolve → EDNS fix-up
      - the behavior table moves here from SPEC-daemon §5 (NOTIMP, REFUSED for signed queries
        and AXFR/IXFR, SERVFAIL)
      - `QueryEventSink` + `NoopSink` (Q8), with the event fields M2 can fill
- [x] SPEC-daemon amendment:
      - the `[blocking]` table: enabled, mode, fixed IPv4/IPv6, TTL, EDE setting,
        special-domain switches
      - list sources: adlist files with kind block/allow, exact allow/deny, regex allow/deny
      - the data directory for `gravity.bin`
      - what happens with a missing list file or a bad regex
      - the startup order: compile → mmap → snapshot → bind
- [x] Settles the pipeline and daemon rows of plan §10.5

**Verification:**
- [x] Felix approves both

**Implementation note:** SPEC-pipeline.md (new) and SPEC-daemon §10 (amendment). Settles: `QueryEvent<'a>` borrows the name, no timestamp/interning; the EDNS fix-up moves to the pipeline; `QueryEventSink` lives in pipeline until M4; config `[storage] data_dir` + `[blocking]` with `[[blocking.adlists]] path/kind` and four manual arrays; relative paths resolve against the config file; a missing list file fails startup; lists compile before the runtime starts. **Capability-map change:** pipeline → dns-server (it implements `Handler`, as plan §10.3 says); SPEC §6 and ARCHITECTURE §2 updated (decision-log #49).

**Dependencies:** M2.6

**Files likely touched:** `SPEC-pipeline.md`, `SPEC-daemon.md`

**Estimated scope:** S (docs)

### - [x] M2.13 pipeline: `Pipeline<R: Resolve>` replaces `ForwardHandler`

**Description:** Creates the `fenrir-pipeline` crate. The M1 handler's logic moves into the
pipeline, which adds the policy step: blocked queries are answered locally, and everything else
goes to the resolver as before.

**Acceptance criteria:**
- [x] `Pipeline<R: Resolve>` per SPEC-pipeline, generic (ADR-005). `ForwardHandler` is removed
      from the daemon, and its tests move here and still pass
- [x] The blocked path is `decide` → reply selection → dns-wire synthesis with the client's
      EDNS → `Outcome::Reply`. It never calls the resolver
- [x] The snapshot is loaded once per query (`ArcSwap::load`). Each query sends one
      `QueryEvent` to the sink (a no-op in M2)
- [x] Tests with a fake `Resolve` that counts calls:
      - a blocked query → 0 resolver calls and the right reply
      - an allowed query is forwarded unchanged
      - `IP` mode uses `Request.local`
      - the M1 behavior table still holds
      - a snapshot swapped between two queries applies to the second

**Verification:**
- [x] `cargo test -p fenrir-pipeline`
- [x] `cargo test -p fenrir`: the M1 end-to-end tests are unchanged
- [x] Gate passes

**Implementation note:** New crate `fenrir-pipeline` (`pipeline.rs`, `event.rs`). `ForwardHandler` deleted; its 8 tests moved to `crates/pipeline/tests/pipeline.rs` (merged into 6, same assertions, plus event checks) next to 4 new ones (blocked path with 0 resolver calls and EDE, IP mode with `Request.local` v4/v6, special domain, snapshot swap). The daemon uses `Pipeline<Resolver, NoopSink>` with a default policy until M2.14; `Daemon::bind(&config)` and the M1 end-to-end tests are unchanged and pass. Not split: the move is a deletion, and the new crate is ~200 lines.

**Dependencies:** M2.8, M2.11, M2.12

**Files likely touched:** `Cargo.toml`, `crates/pipeline/*`, `crates/fenrir/src/{handler.rs,daemon.rs}`,
`crates/fenrir/Cargo.toml`

**Estimated scope:** M. If it grows past ~300 lines, split it: first move `ForwardHandler` into
the pipeline unchanged, then add the policy step.

### - [x] M2.14 daemon: list files → `gravity.bin` → snapshot (M2 demo)

**Description:** The daemon reads the M2 config, compiles the configured list files into
`gravity.bin`, maps the file, builds the policy snapshot and serves through the pipeline. This
completes the M2 demo.

**Acceptance criteria:**
- [x] Config keys per the SPEC-daemon amendment, with `deny_unknown_fields`. Each new error
      has a test
- [x] List-file reader (the M2 stand-in for M4's gravity, Q7):
      - one entry per line
      - `#` comments and blank lines are skipped
      - a plain domain or `||d^` (`@@||d^` in allow files)
      - names are normalized with the dns-wire rules
      - invalid lines are counted, with one summary log line per file, and aren't fatal
- [x] Startup:
      - compile to `<data_dir>/gravity.bin` with the atomic writer
      - open it with the mmap reader, build the snapshot, publish it through `ArcSwap`
      - no list files → an empty blocklist
      - one log line with the entry count, adlist count and build time
- [x] `deploy/fenrir.dev.toml` gains blocking settings, plus an example list `deploy/lists/dev-block.txt`
- [x] End-to-end tests (real daemon, loopback):
      - a listed domain → `0.0.0.0` (A) and `::` (AAAA), with EDE text `gravity`
      - `||d^` blocks a subdomain, and an allow-file entry beats it
      - exact deny and regex deny from the config work
      - an unlisted domain is still forwarded through `FakeUpstream`
      - `use-application-dns.net` → NXDOMAIN
      - a blocked answer over TCP

**Verification:**
- [x] `cargo test -p fenrir`
- [x] Gate passes
- [x] Manual: `dig @127.0.0.1 -p 1053 <listed domain>` → `0.0.0.0` and `EDE: 15 (Blocked): (gravity)`

**Implementation note:** Two commits: config (`[storage]`, `[blocking]`, path resolution in `Config::load`), then `lists.rs` (parser), `blocking.rs` (`build_policy`: lists → `gravity.bin` → mmap → snapshot, run by `serve` before the runtime starts) and the wiring. `Daemon::bind(&config, policy)` now takes the policy, so the M1 end-to-end tests go through a shared `tests/common::bind` (temp data dir); their assertions are unchanged. `tests/blocking.rs`: 8 tests. Manual run with `deploy/fenrir.dev.toml`: `doubleclick.net` → `0.0.0.0`, AA, TTL 2, EDE bytes `00 0f` + `gravity` (macOS's dig 9.10.6 prints EDE raw as `OPT=15`, decision-log #52); `ad.doubleclick.net AAAA` → `::`; `denied.example.com` over TCP → `0.0.0.0`; `use-application-dns.net` → NXDOMAIN; `example.com` forwarded. Startup log: `gravity loaded entries=5 adlists=1 invalid=0 gravity_bytes=136 build_ms=20`.

**Dependencies:** M2.3, M2.4, M2.13

**Files likely touched:** `crates/fenrir/src/{config.rs,daemon.rs,lists.rs}`,
`crates/fenrir/tests/blocking.rs`, `deploy/fenrir.dev.toml`, `deploy/lists/dev-block.txt`

**Estimated scope:** M. Likely split: config + list reader first, then wiring + end-to-end tests.

### - [x] M2.15 M2 benchmark entry, demo, docs

**Description:** Closes M2 as SPEC §6.1 requires: a demo plus a benchmark entry.

**Acceptance criteria:**
- [x] `bench/results/<date>-M2.md` contains:
      - criterion numbers for blocklist lookup (hit, miss, suffix walk), blocked-answer
        synthesis and `decide()`
      - `dnsperf` over loopback on blocked names only (no upstream involved), labeled "not
        reference hardware"
      - `dnsperf -m tcp` after M2.1, compared with M1's 2.9 s
      - for a synthetic 1M-domain gravity: compile time, file size, startup time, and idle
        and loaded RSS
- [x] ARCHITECTURE §10 marks ADR-002 accepted. Specs match the code, with "As built" sections
      wherever the code changed them
- [x] The chunk summary contains the full M2 demo script

**Verification:**
- [x] Gate passes
- [x] Manual: Felix runs the demo script

**Implementation note:** `bench/results/2026-12-17-M2.md` (criterion: lookup, `write_blocked`, `decide`; dnsperf on blocked names UDP 20k QPS at 38 µs, ~98k QPS saturated, TCP 20k at 25 µs; TCP forwarded 32.4 ms vs M1's 2.89 s; 1M gravity: compile 169–224 ms, 10,000,080 B, startup 234 ms, RSS 11.6 MiB on musl; demo script). New benches `crates/policy/benches/decide.rs` and `write_blocked` in `crates/dns-wire/benches/parse.rs`; `bench/queries/m2-blocked.txt`. The `dns_query_parse` fuzz target was extended (`write_blocked`, `from_text`) and ran 10 min clean. "As built" sections in SPEC-blocklist, -policy, -pipeline and -daemon. ARCHITECTURE §10 already lists ADR-002 as accepted (M2.2). Decision-log #55–#58.

**Dependencies:** M2.14

**Files likely touched:** `bench/queries/m2-blocked.txt`, `bench/results/<date>-M2.md`,
`ARCHITECTURE.md`, `SPEC-*.md`

**Estimated scope:** S

### - [x] Checkpoint J: M2 done
- [x] The §6.1 M2 demo passes: a domain from a local list file returns `0.0.0.0`
      (`doubleclick.net` from `deploy/lists/dev-block.txt`, run 2026-12-17)
- [x] Gate passes (246 tests). Linux checked in Docker for blocklist, dns-server and the
      musl build; hosted CI needs the push
- [x] Felix has approved → push: approved by Felix 2026-12-18 and pushed with M2 (daaf701), CI run 50251808842 green on Linux and macOS; then Gate G3

---

# M3 Fast

> Detailed 2026-12-18 (plan §11). Autonomous run: decisions go to `decision-log.md` (#59+).
> Demo: a repeated query is answered from the cache with zero allocations; first Pi numbers.

- [x] **Gate G3 (software):** ADR-003 written (M3.1, logged) ✅; zig + cargo-zigbuild installed ✅.
      **Physical-Pi access/testing deferred by Felix: no device yet; does not block M4.**

## Phase K: Cache

### - [x] M3.1 `SPEC-cache.md` + ADR-003 + amendments

**Description:** Specifies the `cache` crate (entry layout, TTL math, byte budget, eviction,
what is cached), the dns-wire reply walker it needs, the pipeline's cache path and the daemon's
`[cache]` table. ADR-003 records "store wire bytes + TTL offsets".

**Acceptance criteria:**
- [x] ADR-003: context (hit = memcpy), decision, alternatives (decoded records, hickory
      `Message`, per-RRset cache), consequences (whole-message lifetime, key duplication)
- [x] SPEC-cache: API, entry cost formula, TTL rules (RFC 1035 §3.2.1, RFC 2181 §8, RFC 2308
      §5), what is never cached, eviction, stats, tests
- [x] SPEC-dns-wire §5c (`walk_reply`), SPEC-pipeline §3a (cache rows), SPEC-daemon §11 (`[cache]`)
- [x] ARCHITECTURE §6/§10 point to ADR-003

**Verification:** Felix reviews with the decision log.

**Implementation note:** `SPEC-cache.md`, `docs/adr/003-cache-wire-bytes.md`, SPEC-dns-wire §5c, SPEC-pipeline §3a, SPEC-daemon §11; ARCHITECTURE §6/§10 updated. Written and used under the autonomous-run instruction (decision-log #59–#65).

**Dependencies:** Gate G3 (ADR part). **Files:** `SPEC-cache.md`, `docs/adr/003-cache-wire-bytes.md`,
`SPEC-dns-wire.md`, `SPEC-pipeline.md`, `SPEC-daemon.md`, `ARCHITECTURE.md`

**Estimated scope:** S (docs)

### - [x] M3.2 dns-wire: reply walker

**Description:** One bounded walk over an upstream reply that returns what a cache needs: the
offset of every TTL field (all records except OPT), the smallest TTL, and the negative-caching
TTL from an SOA in the authority section (RFC 2308 §5).

**Acceptance criteria:**
- [x] `walk_reply(reply, &mut Vec<u16>) -> Result<ReplyInfo, ParseError>` per SPEC-dns-wire §5c,
      sharing the record walker (no second parser)
- [x] TTLs with the top bit set count as 0 (RFC 2181 §8). The SOA's MINIMUM is read only after
      both names were skipped inside its RDATA
- [x] Tests: offsets point at the right bytes (hickory-built replies, compressed names, OPT
      skipped), min TTL, SOA rules, malformed SOA, every error path
- [x] The `dns_response_walk` fuzz target runs it (smoke run)

**Verification:** `cargo test -p fenrir-dns-wire reply`; gate passes.

**Implementation note:** `reply.rs` (`walk_reply`, `ReplyInfo`); `rr.rs` gained `walk_with`, which hands each record's envelope (`Record`: section, type, TTL offset and value, RDATA range) to a visitor; `walk` is `walk_with` with a no-op. New `ParseError::MalformedSoa`. 8 `reply_*` tests (hickory-built replies with compression; offsets checked by patching and re-decoding). Six mutants (OPT skip, SOA section, first-SOA-only, both SOA bounds, top-bit rule) each fail tests. Fuzz: `dns_response_walk` checks offsets ordered and in bounds, one per non-OPT record, and that `walk_reply` accepting implies `strip_opt` accepting; 60 s smoke, 16.8 M runs, clean.

**Dependencies:** M3.1. **Files:** `crates/dns-wire/src/{rr.rs,reply.rs,lib.rs}`, `fuzz/fuzz_targets/dns_response_walk.rs`

**Estimated scope:** S

### - [x] M3.3 cache: byte-capped LRU + TTL math

**Description:** New crate `fenrir-cache`: `QueryKey` → upstream reply bytes. A hit copies the
bytes into the caller's buffer and lowers every TTL by the entry's age.

**Acceptance criteria:**
- [x] `Cache::new(CacheOptions)`, `get(&key, now, out) -> bool`, `insert(&key, reply, now)`,
      `stats()`, per SPEC-cache. Clock injected (`Instant`), no I/O
- [x] Byte budget: the entry cost formula of SPEC-cache; inserting evicts the least recently
      used entries until the new one fits; an entry over the per-entry cap isn't stored
- [x] TTL math: age in whole seconds; a hit writes `ttl − age`; at `age ≥ lifetime` the entry is
      a miss and is removed; lifetime clamped to `max_ttl`; TTL 0 → not cached
- [x] Tests: hit/miss, TTL decrement, expiry, LRU order, budget never exceeded, replacing a key,
      DO/CD split entries

**Verification:** `cargo test -p fenrir-cache`; gate passes.

**Implementation note:** New crate `fenrir-cache` (`cache.rs`: slab `Vec<Option<Slot>>` + free list + index-linked LRU list + `HashMap<QueryKey, u32>`; `rules.rs`: `Skip`, `lifetime`). Negative answers are `Skip::NoSoa` until M3.4. On this Mac (64-bit) `ENTRY_OVERHEAD` is 620 B, so a typical 100-byte reply costs ~730 B (decision-log #66). 11 tests in `tests/cache.rs` incl. a proptest (budget never exceeded, counters add up); 5 mutants (eviction loop, LRU touch on hit, the `min(orig, lifetime)` cap, the expiry bound, replace) each fail a test.

**Dependencies:** M3.2. **Files:** `Cargo.toml`, `crates/cache/*`

**Estimated scope:** M

### - [x] M3.4 cache: negative caching (RFC 2308) and what is never cached

**Description:** NXDOMAIN and NODATA are cached for the SOA's negative TTL, capped by
`negative_max_ttl`. Everything that must not be reused isn't stored.

**Acceptance criteria:**
- [x] NXDOMAIN / NODATA with an SOA → cached for min(SOA TTL, MINIMUM, other TTLs), capped
- [x] Without an SOA → not cached (RFC 2308 §5). SERVFAIL, REFUSED, other rcodes, TC=1, a
      non-zero extended rcode, a malformed reply, a QDCOUNT ≠ 1 → not cached
- [x] `insert` returns the `Skip` reason; `stats().skipped` counts them
- [x] Tests for each row

**Verification:** `cargo test -p fenrir-cache`; gate passes.

**Implementation note:** `rules.rs` `lifetime`: NOERROR/NXDOMAIN without answers need an SOA (`soa_minimum`), lifetime `min(min_ttl, MINIMUM, negative_max_ttl)`; NXDOMAIN behind a CNAME counts the CNAME's TTL. `tests/rules.rs`: 10 tests, one per §5 row (incl. a referral, an SOA in the answer section, an extended RCODE, TC, QR=0, opcode STATUS, QDCOUNT 0, trailing data). 6 mutants each fail a test.

**Dependencies:** M3.3. **Files:** `crates/cache/src/*`

**Estimated scope:** S

### - [x] M3.5 pipeline + daemon: cache path

**Description:** Forwarded queries look in the cache first. A hit is copied, its TTLs aged, and
it gets the same ID/case/OPT fix-up as a fresh reply. A miss is resolved and stored.

**Acceptance criteria:**
- [x] `Pipeline::with_cache(Cache)`; `Status::Cached(ForwardReason)`; the `RefCell` borrow is
      never held across `.await`
- [x] Blocked queries never touch the cache; policy runs before it, so a snapshot swap that
      blocks a cached name blocks it at once
- [x] `[cache]` config: `size` (bytes, 0 = off), `max_ttl`, `negative_max_ttl` (SPEC-daemon §11)
- [x] Tests: second query → 0 resolver calls, ID/case/OPT per client, TTL drops with time
      (paused clock), blocked after a swap, cache off; e2e with `FakeUpstream` sees 1 query for 2

**Verification:** `cargo test -p fenrir-pipeline`, `cargo test -p fenrir`; gate passes. Manual:
`dig` twice → the second answer's TTL is lower and the log says cached.

**Implementation note:** `Pipeline::with_cache`, `cache_stats()`, `Status::Cached`; a pipeline without `with_cache` has a capacity-0 cache (off). The cache now also checks the reply's question against the key (`response_matches`), so a wrong reply is never stored (decision-log #68). Tests: 4 new in `crates/pipeline/tests/pipeline.rs` (ID/case/OPT per client from one entry, paused-clock aging and expiry, a newly blocked cached name, no cache / wrong reply), `[cache]` config tests, `crates/fenrir/tests/cache.rs` (3 e2e: 1 upstream query for 2, `size = 0`, a large cached answer still TC over UDP). `forward_tcp.rs` now runs with the cache off (#69). Manual with `deploy/fenrir.dev.toml`: `dig example.com` 32 ms TTL 125, two seconds later 0 ms TTL 123; a NODATA with SOA (MINIMUM 1800) came back with SOA TTL 1799.

**Dependencies:** M3.4. **Files:** `crates/pipeline/*`, `crates/fenrir/src/{config.rs,daemon.rs}`,
`crates/fenrir/tests/cache.rs`, `deploy/fenrir.dev.toml`

**Estimated scope:** M

### - [x] M3.6 testkit: counting allocator + zero-allocation tests

**Description:** Proves SPEC §7.1.2: blocked and cache-hit answers make no heap allocation.

**Acceptance criteria:**
- [x] `testkit::CountingAllocator` (wraps `System`, counts per thread) and
      `allocations_during(f)`. Its `unsafe impl GlobalAlloc` is the second `unsafe` in the
      workspace, dev-only (decision log)
- [x] `crates/pipeline/tests/alloc.rs`: after a warm-up, a blocked query and a cache hit (UDP
      and EDNS client) allocate 0 times; a sanity check shows a miss does allocate
- [x] The test fails if the hit path allocates (checked by adding an allocation)

**Verification:** `cargo test -p fenrir-pipeline --test alloc`; gate passes.

**Implementation note:** `testkit::CountingAllocator` (const thread-local `Cell<u64>`, `alloc`/`alloc_zeroed`/`realloc` counted), `allocations()`, `allocations_during(f)`. `tests/alloc.rs` installs it, polls `Pipeline::handle` once by hand with `Waker::noop()` (no runtime), after one warm-up run of the same query: blocked (A, AAAA + EDNS/DO) and cache hit (plain, EDNS) make **0 allocations**, a miss makes some. Adding a `vec![..]` to either path fails the test. 20 runs + a release-mode run, no flakes. SPEC §8 lists the dev-only `unsafe` (#71).

**Dependencies:** M3.5. **Files:** `crates/testkit/src/alloc.rs`, `crates/pipeline/tests/alloc.rs`

**Estimated scope:** S

### - [x] Checkpoint K: Cache
- [x] Gate passes (286 tests). A repeated `dig` is answered from the cache with a lower TTL (M3.5 manual run)
- [x] Zero-allocation test passes for blocked and cache-hit paths (M3.6)
- [x] Felix authorized closing prior checkpoints; pushed through `d0e533b` before M4 planning.

**Hosted CI:** not verified in this session (no `gh` installed); no green-CI claim is made.

## Phase L: Numbers

### - [x] M3.7 Eviction bench: LRU vs SIEVE vs S3-FIFO → choose

**Description:** Measure before choosing (SPEC §7.1.1): hit ratio on DNS-like traces and the
cost per operation, then keep or replace LRU.

**Acceptance criteria:**
- [x] Trace simulator with the three policies under the same byte budget; traces: Zipf
      (α 0.8, 1.0) with one-hit wonders, and a scan
- [x] Results table in `bench/results/<date>-M3.md`; the choice and why in SPEC-cache and the log
- [x] If the winner isn't LRU, the cache switches and every cache test still passes

**Verification:** `cargo bench -p fenrir-cache`; gate passes.

**Implementation note:** `benches/eviction.rs`: three simulators over one slab list, SplitMix64 traces, hit-ratio table printed before criterion runs. SIEVE +6–9 points over LRU, S3-FIFO +0.5–1.3 over SIEVE at 64 % more time → **SIEVE** (decision-log #73). `Cache` now keeps insertion order with a `visited` bit and a hand; `remove` moves the hand off an entry it removes, and eviction starts at the tail if the hand isn't live, so it always evicts. New `Cache::contains` (no side effects) for the order test. The LRU test became a SIEVE test (visited entries survive while the hand moves on); 3 mutants (bit not set, hand not moved on removal, hand not set before eviction) fail it.

**Dependencies:** M3.3. **Files:** `crates/cache/benches/eviction.rs`, `crates/cache/src/*`

**Estimated scope:** M

### - [x] M3.8 `bench/` harness

**Description:** Repeatable load runs: query files, one dnsperf script for the Mac and the Pi,
and criterion numbers for a cache hit.

**Acceptance criteria:**
- [x] `bench/queries/cached.txt` (SPEC §5 name), `bench/dnsperf.sh` (target, file, duration,
      QPS; prints the dnsperf summary and the daemon's RSS when local)
- [x] criterion: `Cache::get` hit and a pipeline cache hit (`crates/pipeline/benches/hit.rs`)
- [x] A Mac loopback run of the cache-hit load ("not reference hardware")

**Verification:** `cargo bench -p fenrir-cache`, `bench/dnsperf.sh` against the dev daemon.

**Implementation note:** `bench/queries/cached.txt` (the 30 popular names of M1), `bench/dnsperf.sh` (warm-up pass, timed run, RSS with `FENRIR_PID`), `crates/cache/benches/hit.rs` (get hit 28 ns, miss 18 ns, insert 213 ns), `crates/pipeline/benches/hit.rs` (`handle` cache hit 208–210 ns, blocked 105 ns). Mac loopback: cache hits at 20k QPS, 41 µs avg UDP / 39 µs TCP, 0 lost; ~97k QPS unlimited (dnsperf-bound); RSS 4.3 → 5.2 MiB. All in `bench/results/2026-12-18-M3.md`.

**Dependencies:** M3.5. **Files:** `bench/*`, `crates/cache/benches/*`, `crates/pipeline/benches/*`

**Estimated scope:** S

### - [x] M3.9 Cross-compile + deploy tooling (physical-Pi run deferred by Felix)

**Description:** Build the static `aarch64-unknown-linux-musl` binary with zigbuild, deploy it
to the Pi Zero 2 W and record the first numbers against SPEC §12.2.

**Acceptance criteria:**
- [x] `cargo zigbuild --release --target aarch64-unknown-linux-musl -p fenrir` works; size recorded (2,600,592 B)
- [x] `bench/pi-deploy.sh` copies binary, config and lists, and starts `fenrir serve` (written, syntax-checked; never run against a Pi)
- **Deferred, not passed — on the Pi:** idle RSS, RSS with a 1M gravity, startup time,
  dnsperf cache-hit and blocked loads (link recorded), idle CPU. Felix has no device yet;
  resume the existing runbook when hardware is available and commands are authorized.
- [x] Fuzz targets 10 min each (SPEC §9): 239 M and 135 M runs, clean

**Status:** software portion complete; hardware criterion explicitly deferred by Felix
(decision-log #78), not a passing hardware test. Done so far: the musl binary (smoke-tested in Docker `alpine`, arm64: cache hit, block, TCP, 2.9 MB RSS), `deploy/fenrir.pi.toml` + `fenrir.pi-1m.toml`, `bench/pi-deploy.sh` (deploy/start/stats/stop, port 1053, no root), the runbook in `bench/results/2026-12-18-M3.md`, both fuzz targets 10 min, the full gate on Linux (Docker).

**Dependencies:** M3.8, Pi access. **Files:** `bench/pi-deploy.sh`, `deploy/fenrir.pi*.toml`, `bench/results/*`

**Estimated scope:** S

### - [x] Checkpoint L: M3 software done (hardware criterion deferred)
- [x] Cache hits are allocation-free (M3.6); **first Pi numbers explicitly deferred, not recorded**.
- [x] Prior evidence: macOS 286 tests, Linux 287; fuzzing clean. Felix authorized closing prior
      checkpoints; pushed through `d0e533b`. Hosted CI status is unverified.

**Hardware follow-up:** execute M3.9's physical-Pi measurements once a device is available.
This remains outstanding validation, outside the autonomous M4 scope.

# M4 Pi-hole core

**Status: M4 software complete — M4.1–M4.28 and checkpoints M–T done.**
Full macOS/Linux gates, real-adlist/per-client/restart demos, both 10-minute fuzz runs and
actual ARM64-musl daemon checks pass. See `bench/results/2026-12-18-M4.md`.
TLS uses the explicitly approved AWS-LC hybrid/classical provider, without lint exceptions.
All commits remain local. Physical-Pi/reference-device validation is deferred, not passed.
Scope stops at M4. M5 and physical-Pi validation are excluded.
Each code task follows RED → GREEN → full workspace tests → fmt → clippy → workspace
build → diff review → explicit-file commit (including task status). The full commands
are in plan §12. Split before coding if a task exceeds ~300 changed lines or five files.

### - [x] M4.1 Store contract and initial schema

**Description:** Store contract and initial schema, within the M4 module contracts.

**Acceptance criteria:**
- [x] Specify managed entities, scoped rules, routes, defaults, constraints and separate history DB before migrations.
- [x] Specify one writer, WAL, bounded commands, read-only readers, errors/shutdown and approved SQLite/TLS features.

**Verification:** Cross-check SPEC §1.2/§6/§7/§10 and existing interfaces before code.

**Dependencies:** None. **Files likely touched:** SPEC-store.md; ADR-006; SPEC.md; ARCHITECTURE.md.

**Estimated scope:** S (docs only).

**Implementation evidence:** Contract cross-checked against SPEC persistence/runtime/security requirements and existing event/policy interfaces. Initial schema recorded before migration code; baseline full gate passes.

### - [x] M4.2 Store migrations

**Description:** Store migrations, within the M4 module contracts.

**Acceptance criteria:**
- [x] Create both databases and default group idempotently; enforce foreign keys and version checks.
- [x] Disposable-DB tests prove reopen, invalid-state errors and rejection of newer schema versions.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.1. **Files likely touched:** crates/store/{Cargo.toml,src/lib.rs,src/schema.rs,tests/schema.rs}; Cargo.toml.

**Estimated scope:** M; split before coding if necessary.

**Implementation evidence:** RED unresolved Database/Error; GREEN 3 schema tests (fresh/reopen/WAL/read-only/constraints/future/unversioned/incomplete/corrupt/I/O). Full workspace tests, fmt, clippy and build pass.

### - [x] M4.3 Store writer and managed entities

**Description:** Store writer and managed entities, within the M4 module contracts.

**Acceptance criteria:**
- [x] Bounded typed commands round-trip adlists/groups/clients/manual rules/records/routes through one writer.
- [x] Transactional writes, off-runtime read-only snapshot loading and joined shutdown report failures explicitly.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.2. **Files likely touched:** crates/store/src/{writer.rs,entities.rs,lib.rs}; crates/store/tests/entities.rs.

**Estimated scope:** M; split before coding if necessary.

**Implementation evidence:** Split into typed snapshot commit plus writer commit. RED missing Managed/replace/load/Writer APIs; GREEN schema/entity/writer tests prove seed idempotence, rollback, read-only snapshot, queue-cap validation and startup errors. Full gate passes.

### - [x] M4.4 Store history batches and retention

**Description:** Store history batches and retention, within the M4 module contracts.

**Acceptance criteria:**
- [x] Persist history in one transaction per batch; read-only history survives reopen.
- [x] Test configurable 30-day retention boundaries and failed-write reporting without silent data loss.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.3. **Files likely touched:** crates/store/src/{history.rs,writer.rs,lib.rs}; crates/store/tests/history.rs.

**Estimated scope:** M; split before coding if necessary.

**Implementation evidence:** RED missing HistoryRow/read_history/history command; GREEN batch test proves durable text rows, strict cutoff, whole-batch rollback, bounded read limits and closed writer detection. Full gate passes.

### - [x] Checkpoint M: Store
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review.

**Evidence:** schema/entity/writer/history tests and full macOS gate pass; no deployment database touched.

### - [x] M4.5 Gravity contract

**Description:** Gravity contract, within the M4 module contracts.

**Acceptance criteria:**
- [x] Specify IDNA hosts/plain/ABP-subset parsing, bounds and existing local-file compatibility.
- [x] Specify conditional downloads, last-good copies, time/body/redirect limits and atomic publication.

**Verification:** Cross-check SPEC §1.2/§6/§7/§10 and existing interfaces before code.

**Dependencies:** M4.1. **Files likely touched:** SPEC-gravity.md; SPEC-daemon.md; SPEC-blocklist.md.

**Estimated scope:** S (docs only).

**Implementation evidence:** SPEC-gravity defines exact accepted formats, IDNA, source/line/entry bounds, conditional validators and atomic last-good cache/candidate publication; checked against SPEC blocking semantics and existing blocklist writer.

### - [x] M4.6 Gravity parsers

**Description:** Gravity parsers, within the M4 module contracts.

**Acceptance criteria:**
- [x] Parse hosts (multiple names), plain domains and only ||d^ / @@||d^; normalize IDNA/case/trailing dots.
- [x] Deduplicate preserving semantics; test malformed/oversized names, comments and rejected ABP syntax.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.5. **Files likely touched:** crates/gravity/{Cargo.toml,src/lib.rs,src/parse.rs,tests/parse.rs}; Cargo.toml.

**Estimated scope:** M; split before coding if necessary.

**Implementation evidence:** RED missing parse/normalize; GREEN hosts, multiple aliases, IDNA, exact/suffix semantics, deduplication, source-kind mismatch, malformed names, HTML and line-limit tests. Full gate passes.

### - [x] M4.7 Conditional adlist downloads

**Implementation evidence:** conditional HTTP/cache tests and authenticated hybrid TLS 1.3,
classical TLS 1.3 and TLS 1.2 handshakes pass, including negative certificate/hostname/group
and incompatible-provider cases. Full macOS gate passes. Actual gravity test executables
cross-compiled to static aarch64-musl and all 8 HTTP/TLS/provider tests passed in network-isolated
Linux ARM64 Docker; no Pi claim. See `bench/results/2026-12-18-M4-tls.md`.

**Description:** Conditional adlist downloads, within the M4 module contracts.

**Acceptance criteria:**
- [x] Use rustls/AWS-LC (hybrid PQ and conventional TLS) with ETag/If-Modified-Since; 304 reuses a valid local copy.
- [x] Loopback tests cover 200/304/status/partial/oversize failures and bounded requests preserving last-good data.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.3, M4.5. **Files likely touched:** crates/gravity/src/{download.rs,lib.rs}; crates/gravity/tests/download.rs; Cargo.toml.

**Estimated scope:** M; split before coding if necessary.

### - [x] M4.8 Compile and publish gravity candidates

**Description:** Compile and publish gravity candidates, within the M4 module contracts.

**Acceptance criteria:**
- [x] Compile enabled sources off-runtime with stable adlist IDs and allow/block membership.
- [x] Validate/map before atomic publication; failure preserves active snapshot and old mapped readers.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.6, M4.7. **Files likely touched:** crates/gravity/src/{compile.rs,lib.rs}; crates/gravity/tests/compile.rs.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing compile/Candidate; GREEN stable-ID/ABP/duplicate-source/invalid-input and retained-reader tests; full gate passes.

### - [x] Checkpoint N: Gravity
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review.

### - [x] M4.9 Query-log contract

**Description:** Query-log contract, within the M4 module contracts.

**Acceptance criteria:**
- [x] Settle fixed-size event/sink contract without a pipeline/query-log dependency cycle.
- [x] Specify bounds for intake/ring/name/client tables/sketch/pending batches and flush/failure/shutdown behavior.

**Verification:** Cross-check SPEC §1.2/§6/§7/§10 and existing interfaces before code.

**Dependencies:** M4.1. **Files likely touched:** SPEC-query-log.md; SPEC-pipeline.md; ARCHITECTURE.md.

**Estimated scope:** S (docs only).

**Evidence:** Contract cross-checked against runtime ownership, fixed-size events, A6, store batch API and no-block/no-allocation requirements.

### - [x] M4.10 Bounded intake, ring and interning

**Description:** Bounded intake, ring and interning, within the M4 module contracts.

**Acceptance criteria:**
- [x] Non-blocking intake drops/counts overflow and does not allocate on blocked/local/cache-hit paths.
- [x] Unique-name/client churn stays within byte/entry caps; ring/pending references prevent premature ID reuse.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.9. **Files likely touched:** crates/query-log/{Cargo.toml,src/lib.rs,src/ring.rs,tests/ring.rs}; Cargo.toml.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing Log/Limits; GREEN bounded churn, pending-ID lifetime, closure, invalid config and repeated intake wrap/full zero-allocation checks. Full gate passes.

### - [x] M4.11 Counters and top-N sketch

**Description:** Counters and top-N sketch, within the M4 module contracts.

**Acceptance criteria:**
- [x] Count total/blocked/cached/local/forwarded/failures/drops consistently through ring wraps.
- [x] Bound approximate top-domain/client memory; deterministic ranking tests and no unbounded exact-name map.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.10. **Files likely touched:** crates/query-log/src/{stats.rs,lib.rs}; crates/query-log/tests/stats.rs.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing HeavyHitters; GREEN fixed-cap Space-Saving estimates/error, heavy-name ranking and counters independent of ring eviction/intern drops; full gate passes.

### - [x] M4.12 Batched query persistence and drain

**Description:** Batched query persistence and drain, within the M4 module contracts.

**Acceptance criteria:**
- [x] Flush through store batches every configured interval (default 60 seconds); default retention 30 days.
- [x] Backpressure/failure stays bounded and observable; final drain persists history proven across restart.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.4, M4.10. **Files likely touched:** crates/query-log/src/{flush.rs,lib.rs}; crates/query-log/tests/flush.rs.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing collector run; GREEN final drain durability and closed-writer error tests, plus store strict retention/rollback tests. Bounded one-batch retry and long-sleep/Notify lifecycle; full gate passes.

### - [x] Checkpoint O: Query log
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review.

### - [x] M4.13 Policy groups, local records and routes contract

**Description:** Policy groups, local records and routes contract, within the M4 module contracts.

**Acceptance criteria:**
- [x] Specify A5 group-scoped manual rules, A8 local CNAME, source-IP client identity and default/network precedence.
- [x] Specify local A/AAAA/PTR/CNAME precedence and bounds, pi.hole/hostname, routes and cache/coalescing isolation.

**Verification:** Cross-check SPEC §1.2/§6/§7/§10 and existing interfaces before code.

**Dependencies:** M4.1. **Files likely touched:** SPEC-policy.md; SPEC-pipeline.md; SPEC-cache.md; SPEC-daemon.md; ARCHITECTURE.md.

**Estimated scope:** S (docs only).

**Evidence:** M4 policy contract records source-IP identity/longest prefix, default/manual groups, bounded local answers, route isolation and cached CNAME semantics before code.

### - [x] M4.14 Client groups and adlist masks

**Description:** Client groups and adlist masks, within the M4 module contracts.

**Acceptance criteria:**
- [x] Exact IP wins over longest-prefix network; unknown clients use default; reject conflicts.
- [x] Intersect client groups with enabled adlists/antigravity without allocations or decision-order regressions.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.3, M4.13. **Files likely touched:** crates/policy/src/{groups.rs,build.rs,snapshot.rs}; crates/policy/tests/groups.rs.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing ClientGroups API; GREEN stable adlist IDs, host-over-network precedence, canonical duplicate rejection and default-group isolation; full gate passes.

### - [x] M4.15 Group-scoped manual rules

**Description:** Group-scoped manual rules, within the M4 module contracts.

**Acceptance criteria:**
- [x] Scope exact/regex allow/deny by client groups, preserving SPEC precedence and regex order.
- [x] Test cross-client isolation and explicit default-group mapping of existing unscoped config.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.14. **Files likely touched:** crates/policy/src/{build.rs,snapshot.rs,regex.rs}; crates/policy/tests/groups.rs.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing scoped manual API; GREEN cross-client exact/regex/allow precedence and all existing policy tests. Full gate passes.

### - [x] Checkpoint P: Client policy
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review.

### - [x] M4.16 Local-answer wire synthesis

**Description:** Local-answer wire synthesis, within the M4 module contracts.

**Acceptance criteria:**
- [x] Write bounded caller-buffer A/AAAA/PTR/CNAME answers with correct flags, TTL, question and EDNS.
- [x] Independent hickory parsing proves QTYPE/NODATA/case/family behavior; no input panic or unchecked indexing.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.13. **Files likely touched:** crates/dns-wire/src/{local.rs,lib.rs}; crates/dns-wire/tests/local.rs; SPEC-dns-wire.md.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing local writer/types; GREEN independent hickory decoding verifies CNAME/A TTLs, authoritative NODATA, flags and record cap. Full gate passes.

### - [x] M4.17 Local record policy

**Description:** Local record policy, within the M4 module contracts.

**Acceptance criteria:**
- [x] Return local A/AAAA/PTR and bounded CNAME chains after documented policy checks; reject cycles/conflicts.
- [x] Test pi.hole/configured hostname, wrong-type/unknown behavior and allocation-free lookup.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.14, M4.16. **Files likely touched:** crates/policy/src/{local.rs,build.rs,snapshot.rs}; crates/policy/tests/local.rs.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing builder/local lookup; GREEN local chain/NODATA/PTR setup, cycle/missing-target/family rejection and existing tests; full gate passes.

### - [x] M4.18 Conditional forwarding and route isolation

**Description:** Conditional forwarding and route isolation, within the M4 module contracts.

**Acceptance criteria:**
- [x] Select most-specific configured domain/reverse-zone route and pass RouteId instead of always DEFAULT.
- [x] Identical-question/different-route tests prove cache/coalescing isolation and no unintended resolver fallback.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.13. **Files likely touched:** policy routes; upstream resolver; pipeline; route tests (split before exceeding five files).

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED different-route coalescing test observes one wrong shared exchange; GREEN route suffix selection and default-cache bypass regression, full suite passes. Resolver dispatch wiring remains in daemon task M4.24.

### - [x] M4.19 CNAME reply walking and cache metadata

**Description:** CNAME reply walking and cache metadata, within the M4 module contracts.

**Acceptance criteria:**
- [x] Bounds-check CNAME owner/target relations, compression, RDATA and chain limits.
- [x] Store byte-accounted metadata; test malformed/looping/deep/unrelated chains without hit-path allocations.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.13. **Files likely touched:** dns-wire {rr.rs,reply.rs}; cache cache.rs; reply/cache tests.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing chain API; GREEN reachability/unrelated-record and loop regression with independent compressed hickory encoding. Fixed stack metadata decodes raw cached bytes without heap allocations; no extra per-entry memory. Full gate passes.

### - [x] M4.20 Pipeline local answers and CNAME inspection

**Description:** Pipeline local answers and CNAME inspection, within the M4 module contracts.

**Acceptance criteria:**
- [x] Synthesize local replies; inspect relevant forwarded/cached chains with current client rules/allow overrides.
- [x] Test blocked EDE/status, cross-client cache safety and zero allocations with real event intake.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.15, M4.17, M4.18, M4.19. **Files likely touched:** crates/pipeline/src/{pipeline.rs,event.rs}; crates/pipeline/tests/{pipeline.rs,alloc.rs}.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing Local/Cname status; GREEN local path makes no resolver call, policy swap blocks cached relevant chain, exact-allow bypass and raw-cache preservation. Existing zero-allocation tests and full gate pass.

### - [x] Checkpoint Q: Local/routed/CNAME answers
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review.

### - [x] M4.21 Rate-limit contract

**Description:** Rate-limit contract, within the M4 module contracts.

**Acceptance criteria:**
- [x] Specify shared UDP/TCP source-IP accounting: 1000 queries/60 s, REFUSED and no query-log event.
- [x] Specify monotonic fixed-window threshold/full-under-limit-window recovery and bounded safe overflow.

**Verification:** Cross-check SPEC §1.2/§6/§7/§10 and existing interfaces before code.

**Dependencies:** M4.1. **Files likely touched:** SPEC-dns-server.md; SPEC-daemon.md; SPEC-pipeline.md.

**Estimated scope:** S (docs only).

**Evidence:** Contract fixes threshold/recovery, shared transport state, bounded saturation and not-logged refusal before code.

### - [x] M4.22 Bounded rate-limit state machine

**Description:** Bounded rate-limit state machine, within the M4 module contracts.

**Acceptance criteria:**
- [x] Injected-clock tests prove exact threshold/window boundary and full-interval recovery.
- [x] Share protocol state per IP; test IPv4/IPv6 independence and source-churn cap without limiter bypass.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.21. **Files likely touched:** crates/dns-server/src/{rate.rs,lib.rs}; crates/dns-server/tests/rate.rs.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing limiter; GREEN exact threshold, full under-limit window recovery, fail-closed cap, idle expiry and invalid interval tests; full gate passes.

### - [x] M4.23 UDP/TCP rate-limit admission

**Description:** UDP/TCP rate-limit admission, within the M4 module contracts.

**Acceptance criteria:**
- [x] Enforce after ACL and before handler across listeners/protocols; over-limit gets valid REFUSED.
- [x] Socket tests prove no handler/log invocation; preserve existing ACL assertions and security defaults.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.22. **Files likely touched:** crates/dns-server/src/{admit.rs,udp.rs,tcp.rs}; rate tests; fenrir config.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing server rate options; GREEN UDP consumes first allowance, subsequent TCP requests both REFUSED on a still-open connection with no additional handler calls. Full gate passes; daemon config wiring follows in M4.24.

### - [x] Checkpoint R: Rate limiting
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review.

### - [x] M4.24 Daemon managed-state bootstrap

**Description:** Daemon managed-state bootstrap, within the M4 module contracts.

**Acceptance criteria:**
- [x] Open storage/load managed state off-runtime; document non-destructive idempotent TOML/local-list seeding.
- [x] Build full snapshot/routes before serving; restart preserves managed entities rather than overwriting them.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.3, M4.15, M4.17, M4.18. **Files likely touched:** fenrir {config.rs,daemon.rs,blocking.rs}; tests/managed.rs; SPEC-daemon.md.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing open_managed; GREEN one-time seed, persisted edits/reopen, exclusive-lock refusal and policy validation. Full gate passes; production lifecycle wiring follows M4.26.

### - [x] M4.25 Daemon gravity update and hot swap

**Description:** Daemon gravity update and hot swap, within the M4 module contracts.

**Acceptance criteria:**
- [x] Expose pre-M5 offline update and scheduled in-process updates with bounded compile concurrency.
- [x] Continuous loopback load during swaps has zero failed queries; failures retain prior policy.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.8, M4.24. **Files likely touched:** fenrir {main.rs,daemon.rs,gravity.rs}; tests/gravity.rs; deploy/fenrir.dev.toml.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED missing update_gravity; GREEN 100 loopback UDP queries succeed across update, new rules become visible, invalid source preserves active policy. Full gate passes.

### - [x] M4.26 Daemon query-log lifecycle

**Description:** Daemon query-log lifecycle, within the M4 module contracts.

**Acceptance criteria:**
- [x] Wire real bounded sink/stats/flush/retention through startup and serving.
- [x] SIGINT/SIGTERM drain logs/join writer; subprocess restart proves durability, rate-limit exclusion and drop visibility.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.12, M4.20, M4.24. **Files likely touched:** fenrir {daemon.rs,config.rs,main.rs}; tests/history.rs; deploy/fenrir.dev.toml.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** RED production subprocess ignores configured rate_count; GREEN two actual serve/SIGTERM/restart cycles prove final history flush, preserved managed state and no rate-limit log rows. Full gate passes.

### - [x] Checkpoint S: Daemon integration
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review.

### - [x] M4.27 M4 end-to-end parity regressions

**Description:** M4 end-to-end parity regressions, within the M4 module contracts.

**Acceptance criteria:**
- [x] Prove per-client lists/manual scopes/default/allow precedence, local records and conditional forwarding.
- [x] Loopback/fakes prove CNAME cache/swap/client parity, durable history, retention, no logged limits and live updates.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.23, M4.25, M4.26. **Files likely touched:** crates/fenrir/tests/{groups.rs,local.rs,routes.rs,cname.rs,history.rs}.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** Real dual-stack UDP clients prove default/kids gravity/manual scopes, local answers, conditional routes, and shared raw CNAME cache isolation. Removing group intersection makes the integration test fail (mutation restored). Real logging sink remains zero-allocation inside blocked/local/cache handlers including full-queue drops. Production restart/update/retention tests pass with full gate.

### - [x] M4.28 M4 runtime demo, benchmarks and closeout

**Description:** M4 runtime demo, benchmarks and closeout, within the M4 module contracts.

**Acceptance criteria:**
- [x] Opt-in real-adlist demo records source/time, per-client blocking and history after restart; cap external DNS load.
- [x] Record Mac/Linux gates/measurements, allocation checks, static musl build/size and 10-minute wire fuzz runs; stop at M4, Pi deferred.

**Verification:** Focused tests for these criteria, then full test/build/fmt/clippy gate (plan §12); runtime checks use loopback/temp databases.

**Dependencies:** M4.27. **Files likely touched:** bench/results/*-M4.md; bench/; tasks/plan.md; tasks/todo.md; decision-log.md.

**Estimated scope:** M; split before coding if necessary.

**Evidence:** Real HTTPS adlist (91,980 entries), live grouped/local/lock/restart checks, reproducible zero-public-DNS-load harness, 324 macOS/325 Linux tests, fmt/clippy/build, 2x601-second clean fuzzing, final static ARM64-musl executable and Alpine HTTPS/restart checks. Overflow counters and deliberate limits are documented; physical Pi deferred, M5 untouched.

### - [x] Checkpoint T: M4 complete
- [x] All phase acceptance criteria and applicable full gates pass; evidence and decisions recorded.
- [x] Checkpoint commits ready for review. M4 demo passes; physical-Pi results explicitly deferred.

---

# M5 Operable

> **Approved by Felix at Gate G5, with one condition: keep it small.** Plan: §13. Contracts:
> SPEC-api, ADR-009, SPEC-daemon §13. The docs (M5.1) are approved; no code is written yet.
>
> **Size limit:** the task shares add up to about 1,500 lines of Rust, not counting tests. 1,800 is a
> hard stop. A task that would go well over it stops and cuts scope or asks.
> Every code task runs the gate at the top of this file and meets plan §3.

## Phase U: Live state

### - [x] M5.1 `SPEC-api.md`, ADR-009 and amendments

**Description:** Write the contracts before any code, and cut them to what's needed.

**Acceptance criteria:**
- [x] `SPEC-api.md` lists every endpoint, edit, limit and CLI command. ADR-009 covers access
- [x] SPEC-daemon §13 covers live state, startup, reload and the service. SPEC-gravity covers
      failing lists. The other specs name their small additions
- [x] SPEC and ARCHITECTURE agree with them

**Verification:**
- [x] Every managed entity in SPEC-store has an edit, and every edit has a command
- [x] Felix reviewed the docs and dropped the password login

**Dependencies:** Gate G5

**Files likely touched:** `SPEC*.md`, `ARCHITECTURE.md`, `docs/adr/{007,009}-*.md`, `tasks/`

**Estimated scope:** M (docs only)

### - [x] M5.2 One owner for live state

**Description:** The manager task and `Edit` (SPEC-daemon §13.1–13.2, SPEC-api §3). Scheduled
gravity updates go through it too.

**Acceptance criteria:**
- [x] An edit made while a gravity update downloads is still in effect afterwards. This test fails on
      today's code
- [x] An edit that fails to validate or save changes neither SQLite nor the live policy
- [x] A new adlist never inherits a removed list's entries, also not after a restart

**Verification:**
- [x] Unit tests for `apply(state, edit)`: every edit, and every refusal
- [x] E2E: a steady query load across 100 edits gets every answer

**Dependencies:** M5.1

**Files likely touched:** `crates/api/src/{lib,types}.rs`,
`crates/fenrir/src/{manager,service,gravity}.rs`, `crates/blocklist/src/read.rs`

**Estimated scope:** M, about 300 lines

### - [x] M5.3 Start and update despite failing adlists

**Description:** Serve DNS before downloading, and skip lists that fail (SPEC-daemon §13.3,
SPEC-gravity "Failing lists"). **Fixes a bug that exists today.**

**Acceptance criteria:**
- [x] With no `gravity.bin` and every list down, DNS answers within a second and manual rules apply.
      The lists load by themselves once they're reachable
- [x] One dead list doesn't stop the others. If all fail, the active gravity stays
- [x] Each list's last result is available for `fenrir status`

**Verification:**
- [x] Tests with a loopback HTTP server: one of three dead, all dead, recovery
- [x] E2E: a list whose hostname only resolves through the daemon itself loads on the first start

**Dependencies:** M5.2

**Files likely touched:** `crates/fenrir/src/{service,gravity,manager}.rs`,
`crates/fenrir/tests/gravity.rs`

**Estimated scope:** S, about 80 lines

### - [x] M5.4 Swap routes and upstreams while serving

**Description:** Make the resolver table replaceable (SPEC-daemon §13.1, step 4).

**Acceptance criteria:**
- [x] A route added, changed or removed works on the next query, with no SERVFAIL in between
- [x] The default upstreams can be replaced the same way. Unchanged ones keep their health data

**Verification:**
- [x] E2E: route changes under a steady load. The zero-allocation tests still pass

**Dependencies:** M5.2

**Files likely touched:** `crates/fenrir/src/{daemon,manager}.rs`, `crates/fenrir/tests/parity.rs`

**Estimated scope:** S, about 60 lines

### - [x] Checkpoint U: Live state
- [x] Gate passes. Edits survive updates, and a first start with dead lists serves DNS
- [ ] Felix reviews → push

## Phase V: API and first commands

### - [x] M5.5 API with the local token

**Description:** The axum server on loopback with its limits and the token check, serving state, edit
and a basic status (SPEC-api §2, §7, §8).

**Acceptance criteria:**
- [x] Every route answers 401 without a valid token. `cli.token` is new at each start, mode 0600
- [x] It listens on `127.0.0.1` only
- [x] All limits in SPEC-api §7 that apply so far hold, and DNS keeps answering while they're reached

**Verification:**
- [x] A test walks all routes without a token. Tests per limit, including a client that sends its
      headers one byte at a time
- [x] Manual: `curl -H "Authorization: Bearer $(cat …/cli.token)" http://127.0.0.1:8053/api/status`

**Dependencies:** M5.2

**Files likely touched:** `crates/api/src/{lib,listen}.rs`,
`crates/fenrir/src/{config,service}.rs`, `crates/api/tests/api.rs`

**Estimated scope:** M, about 200 lines

### - [x] M5.6 CLI: `status`, `allow` and `deny`

**Description:** The client every command uses, with the first full slice.

**Acceptance criteria:**
- [x] It finds the port and token by itself. "Not running" and "try sudo" are separate messages
- [x] `allow` and `deny` with `list`, `add`, `remove`, `--regex`, `--wildcard`, `--group`. A change
      applies to the next query and survives a restart
- [x] A bad name or regex is refused with the reason

**Verification:**
- [x] E2E with the real binary: `deny add` → `dig` gives `0.0.0.0`; `remove` → resolves again
- [x] Manual: `fenrir deny add --regex '(^|\.)doubleclick\.net$'`

**Dependencies:** M5.5

**Files likely touched:** `crates/fenrir/src/{main,cli}.rs`, `crates/fenrir/tests/cli.rs`

**Estimated scope:** M, about 200 lines

### - [x] Checkpoint V: First commands
- [x] Gate passes. Rules can be managed on a running daemon
- [ ] Felix tries it → push

## Phase W: Management

### - [x] M5.7 CLI: adlists and `gravity update`

**Description:** Manage subscriptions and start updates. The offline `gravity update` goes away.

**Acceptance criteria:**
- [x] `adlist list|add|enable|disable|remove`. Adding or enabling starts an update
- [x] `gravity update` starts or joins an update, waits, and prints one line per list. Exit code 1 if
      a list was stale or skipped
- [x] Local paths are refused. `bench/m4.py` works with the new command

**Verification:**
- [x] E2E with a loopback list server: add → blocked; disable → resolves; two updates at once → one
      download; remove, then add another → nothing left over

**Dependencies:** M5.3, M5.6

**Files likely touched:** `crates/api/src/lib.rs`, `crates/fenrir/src/{cli,main,gravity}.rs`,
`crates/fenrir/tests/cli.rs`, `bench/m4.py`

**Estimated scope:** S, about 100 lines

### - [x] M5.8 CLI: groups, clients, records and routes

**Description:** The remaining entities. The edits exist since M5.2, so this is arguments and
printing.

**Acceptance criteria:**
- [x] `group`, `client`, `record` and `route` as in SPEC-api §9, with group names instead of numbers
- [x] Removing a group in use names its users. Loops and conflicting records show the reason

**Verification:**
- [x] E2E: one domain blocked for `127.0.0.1` and allowed for `::1`; a record and a route, live
- [x] Manual: `fenrir record add nas.home A 192.168.1.10`, then `dig`

**Dependencies:** M5.4, M5.6

**Files likely touched:** `crates/fenrir/src/cli.rs`, `crates/fenrir/tests/cli.rs`

**Estimated scope:** S, about 120 lines

### - [x] M5.9 `fenrir query`: why is this blocked?

**Description:** SPEC-api §5.

**Acceptance criteria:**
- [x] Shows the decision and the rule or adlists behind it, optionally for one client
- [x] Sends no DNS query and leaves no trace in stats or log

**Verification:**
- [x] E2E: one case per step of SPEC §1.2's decision order, compared with the real DNS answer

**Dependencies:** M5.7, M5.8

**Files likely touched:** `crates/policy/src/snapshot.rs`, `crates/fenrir/src/{manager,cli}.rs`,
`crates/fenrir/tests/cli.rs`

**Estimated scope:** S, about 60 lines

### - [x] Checkpoint W: Management
- [x] Gate passes. Every managed entity can be changed while serving
- [ ] Felix reviews → push

## Phase X: Visibility

### - [x] M5.10 Numbers in `fenrir status`

**Description:** Totals, top lists and upstream health (SPEC-api §4).

**Acceptance criteria:**
- [x] Shows everything SPEC-api §4 lists, with top lists marked as estimates

**Verification:**
- [x] E2E: a known mix of blocked, cached, local and forwarded queries gives exactly those totals
- [x] The zero-allocation tests still pass

**Dependencies:** M5.6

**Files likely touched:** `crates/query-log/src/{ring,stats,flush}.rs`,
`crates/upstream/src/forwarder.rs`, `crates/fenrir/src/{manager,cli}.rs`

**Estimated scope:** M, about 120 lines

### - [x] M5.11 `fenrir log tail` and `log search`

**Description:** Recent queries from memory, older ones from `queries.db` (SPEC-api §6).

**Acceptance criteria:**
- [x] `tail` shows new queries within about a second and says how many it missed, if any
- [x] `search` filters by client, domain, blocked and time. It stops after 5 s and says so

**Verification:**
- [x] Tests: reading across ring wrap, missed events, each filter, the time limit
- [x] Search time over 3 million generated rows goes into the M5 report

**Dependencies:** M5.10

**Files likely touched:** `crates/query-log/src/{ring,flush}.rs`, `crates/store/src/history.rs`,
`crates/api/src/lib.rs`, `crates/fenrir/src/cli.rs`

**Estimated scope:** M, about 150 lines

### - [x] M5.12 `fenrir blocking off --for 5m`

**Description:** Pause blocking (SPEC-daemon §13.3).

**Acceptance criteria:**
- [x] Blocking comes back by itself, and `status` shows the time left
- [x] Edits and updates during a pause don't end it. Local records and routes keep working

**Verification:**
- [x] Tests with a paused clock: expiry, a second pause, an edit during a pause

**Dependencies:** M5.6

**Files likely touched:** `crates/fenrir/src/{manager,cli}.rs`, `crates/api/src/lib.rs`

**Estimated scope:** S, about 40 lines

### - [x] Checkpoint X: Visibility
- [x] Gate passes. Status, tail and search agree with the queries sent
- [ ] Felix reviews → push

## Phase Y: Service

### - [x] M5.13 `check-config` and SIGHUP

**Description:** SPEC-daemon §13.4.

**Acceptance criteria:**
- [x] `check-config` applies the same checks as `serve` and opens no socket or database
- [x] SIGHUP applies `[upstream]` and `[blocking]`, and warns if another table changed. An invalid
      file changes nothing

**Verification:**
- [x] E2E: change upstream and blocking mode, send SIGHUP, no failed query; then a broken file

**Dependencies:** M5.4

**Files likely touched:** `crates/fenrir/src/{main,config,service,manager}.rs`,
`crates/fenrir/tests/reload.rs`

**Estimated scope:** S, about 60 lines

### - [x] M5.14 systemd unit and install guide

**Description:** SPEC-daemon §13.6.

**Acceptance criteria:**
- [x] `deploy/fenrir.service` and a commented `deploy/fenrir.toml`. `serve` refuses to run as root
- [x] `deploy/README.md` covers install, first list, router DNS setting, upgrade, backup and removal,
      on one page

**Verification:**
- [x] `systemd-analyze verify` is clean in a Linux container
- [x] The Linux test run uses `--user`, since tests start `fenrir serve`

**Dependencies:** M5.13

**Files likely touched:** `deploy/{fenrir.service,fenrir.toml,README.md}`,
`crates/fenrir/src/service.rs`

**Estimated scope:** S, about 10 lines plus the unit and guide

### - [x] M5.15 VM run and M5 closeout

**Description:** Follow the guide on a fresh Debian ARM64 VM, as a stand-in for the Pi, and record the
numbers. **Creates an OrbStack VM on the Mac.**

**Acceptance criteria:**
- [x] The guide works word for word. The service survives a reboot, `kill -9`, reload, an upgrade and
      a first boot without network, with the VM using Fenrir as its own DNS server
- [x] DNS latency with and without heavy API use, memory and binary size are recorded. Flooding the
      API causes no failed DNS query
- [x] Gate passes on macOS and Linux, the static ARM64 build runs, each fuzz target runs 10 minutes
      clean, and the docs match the code

**Verification:**
- [x] `bench/results/<date>-M5.md` holds commands, results and the final line count. Results are
      labelled VM; the Pi stays deferred

**Dependencies:** M5.2–M5.14

**Files likely touched:** `bench/results/*-M5.md`, `deploy/README.md`, `tasks/{plan,todo}.md`,
`decision-log.md`

**Estimated scope:** M

### - [x] Checkpoint Y: M5 done
- [x] Fenrir runs as a service on the VM and is managed fully through the CLI. Pi still deferred
- [ ] Felix reviews → push, then Gate G7

---

# M7 Encrypted upstream

> **Approved with Gate G7's recommendations: DoH only** (decision-log #107). Plan: §14. Contract:
> SPEC-encrypted-upstream, ADR-010. The DoT tasks M7.3 and M7.4 are dropped, and M7.5 merges into M7.7.
> Tests use a local TLS server with a test-only certificate. Internet checks are opt-in.
>
> **Size limit:** about 350 lines of code without tests, hard stop at 450.

## Phase Z: DoT

### - [x] M7.1 `SPEC-encrypted-upstream.md`, ADR-010 and amendments

**Description:** Write the contract for both transports before any code.

**Acceptance criteria:**
- [x] The spec covers connection life cycle, timeouts, limits, certificate checks, padding, config
      syntax and errors, citing RFC 7858, 8484, 8310 and 8467
- [x] ADR-010 records Gate G7: no plaintext fallback, system certificates, upstream IP required
- [x] It decides where the TLS provider check now inside `gravity`'s downloader lives, so both users
      share one copy. SPEC-upstream, SPEC-dns-wire and SPEC-daemon are amended

**Verification:**
- [x] Each of the six traps in plan §14.3 has a rule in the spec and a planned test
- [ ] Felix reviews the specs before M7.2 (left for the final review)

**Dependencies:** Gate G7, Checkpoint Y

**Files likely touched:** `SPEC-encrypted-upstream.md`, `docs/adr/010-encrypted-upstream.md`,
`SPEC-upstream.md`, `SPEC-dns-wire.md`, `SPEC-daemon.md`

**Estimated scope:** M (docs only)

### - [x] M7.2 dns-wire: padding

**Description:** Pad encrypted queries so their length doesn't hint at the name, and remove padding
from replies (RFC 7830, RFC 8467).

**Acceptance criteria:**
- [x] A query is padded so its total length is a multiple of 128 bytes, for every possible name length
- [x] Padding is removed from a reply while its other options stay. Malformed options are an error,
      never a panic
- [x] Plaintext queries are byte for byte what they are today

**Verification:**
- [x] Property test against hickory-proto. The reply fuzz target covers the removal

**Dependencies:** M7.1

**Files likely touched:** `crates/dns-wire/src/{edns,request,response}.rs`,
`crates/dns-wire/tests/padding.rs`, `fuzz/fuzz_targets/`

**Estimated scope:** S

### Dropped: M7.3 DoT: one verified exchange

> **Dropped with DoT (G7-6).** The TLS test server and the certificate tests moved to M7.6.

**Description:** New crate `fenrir-encrypted-upstream`: connect, check the certificate, send one
query, read one reply. Includes the TLS test server in `testkit`.

**Acceptance criteria:**
- [ ] `DotTransport` implements `Transport`. The certificate must be valid for the configured name.
      No option turns that off
- [ ] Unknown CA, wrong name, expired certificate and a plaintext server all give
      `UpstreamError::Tls`, before any query bytes are sent
- [ ] TLS 1.3 and 1.2 work, with the key exchange groups ADR-006 requires

**Verification:**
- [ ] Tests for each case above, plus deadline during connect, during the handshake and mid-reply
- [ ] The test server confirms it received no query in every rejected case

**Dependencies:** M7.1

**Files likely touched:** `crates/encrypted-upstream/{Cargo.toml,src/lib.rs,src/tls.rs,src/dot.rs}`,
`crates/testkit/src/fake_tls.rs`, `crates/encrypted-upstream/tests/dot.rs`

**Estimated scope:** M. Split if needed: test server first

### Dropped: M7.4 DoT: connection reuse and pipelining

> **Dropped with DoT (G7-6).** HTTP/2 does this. Traps 1 and 2 are tested in M7.6.

**Description:** Keep one connection per upstream and send many queries over it at once
(RFC 7766 §6.2.1.1, RFC 7858 §3.4). Handles traps 1 and 2 in plan §14.3.

**Acceptance criteria:**
- [ ] Concurrent queries share one connection and replies may arrive in any order. Each is matched
      by ID and question; unmatched replies are dropped and counted
- [ ] A connection attempt outlives the query that started it, so a slow handshake completes and
      serves the next attempt
- [ ] If a reused connection turns out to be closed, the query is retried once on a new one without
      marking the upstream unhealthy. Idle connections close after a timeout, with no polling

**Verification:**
- [ ] Property test: random reply order, delays, drops and disconnects never mix up answers
- [ ] Tests: handshake slower than the attempt timeout, server closes when idle, server closes with
      queries in flight, cancelled query, in-flight cap

**Dependencies:** M7.3

**Files likely touched:** `crates/encrypted-upstream/src/{conn,dot}.rs`,
`crates/encrypted-upstream/tests/reuse.rs`

**Estimated scope:** M

### Dropped: M7.5 Daemon: `tls://` upstreams

> **Merged into M7.7** for `https://` upstreams.

**Description:** Configure DoT and use it for real queries.

**Acceptance criteria:**
- [ ] `servers = ["tls://9.9.9.9#dns.quad9.net"]` works at startup and through SIGHUP.
      `check-config` explains a missing name or IP
- [ ] With only encrypted upstreams configured, a TLS failure gives SERVFAIL and nothing is sent in
      plaintext. Mixing encrypted and plaintext default upstreams is refused, because the plaintext
      one would act as a fallback
- [ ] Conditional routes stay plaintext. `fenrir status` shows the last TLS error per upstream

**Verification:**
- [ ] E2E: a DoT answer reaches UDP and TCP clients and is cached without padding; with a bad
      certificate, a plaintext listener on the same IP receives nothing
- [ ] Manual, opt-in internet: `dig` through DoT to Quad9

**Dependencies:** M5.4, M5.10, M7.2, M7.4

**Files likely touched:** `crates/fenrir/src/{config,daemon}.rs`,
`crates/fenrir/tests/encrypted.rs`, `deploy/fenrir.toml`

**Estimated scope:** M

### Dropped: Checkpoint Z: DoT

> Its evidence is part of Checkpoint AA.

## Phase AA: DoH and leaks

### - [x] M7.6 DoH transport

**Description:** DNS over HTTP/2 (RFC 8484), using the `reqwest` client already in the project.

**Acceptance criteria:**
- [x] `DohTransport` sends a POST with ID 0 (RFC 8484 §4.1) over one shared HTTP/2 connection. The
      server's IP comes from the config, so no DNS lookup is needed
- [x] Checks status, content type and size (64 KiB at most). No redirects, proxies or cookies
- [x] The `Age` header is subtracted from the TTLs, never going below zero

**Verification:**
- [x] Tests: concurrent queries on one connection, HTTP errors, wrong content type, oversized and
      cut-off bodies, redirect, `Age`, the certificate cases from M7.3
- [x] A fuzz target covers the DoH reply body (SPEC §9): `dns_response_walk` runs the same functions

**Dependencies:** M7.2, M7.3

**Files likely touched:** `crates/encrypted-upstream/src/doh.rs`,
`crates/encrypted-upstream/tests/doh.rs`, `crates/testkit/src/fake_tls.rs`, `fuzz/fuzz_targets/`

**Estimated scope:** M

### - [x] M7.7 Daemon: `https://` upstreams

**Description:** Configure DoH, and show which protocol each upstream uses.

**Acceptance criteria:**
- [x] The `https://` form from G7-3 works at startup and through SIGHUP. (Mixing it with DoT
      went away with DoT.) Mixing it with plaintext is refused, from M7.5
- [x] `fenrir status` shows the protocol per upstream and warns when the default upstream is plaintext

**Verification:**
- [x] E2E: failover from a dead DoH upstream to another one, and back; a bad certificate gives
      SERVFAIL and nothing in plaintext (from M7.5)
- [x] Manual, opt-in internet: DoH to Quad9 uses HTTP/2

**Dependencies:** M7.5, M7.6

**Files likely touched:** `crates/fenrir/src/{config,daemon,cli}.rs`,
`crates/fenrir/tests/encrypted.rs`

**Estimated scope:** S

### - [x] M7.8 Close plaintext leaks, survive a wrong clock

**Description:** Traps 3 and 4 in plan §14.3.

**Acceptance criteria:**
- [x] Adlist downloads look up hostnames through Fenrir's own resolver, not the system's. This also
      works on the first start, and a list's host can't be blocked by Fenrir's own rules
- [x] With the clock far in the past, Fenrir recovers once the time is fixed, without a restart.
      The way the time gets fixed without DNS is settled in M7.1 and written in the install guide
- [x] The log tells "certificate not valid yet, check the clock" apart from other TLS errors

**Verification:**
- [x] E2E: a list host that only the fake encrypted upstream can resolve downloads correctly
- [x] Test: failure, then recovery, with a certificate that isn't valid yet in place of a wrong clock

**Dependencies:** M7.7

**Files likely touched:** `crates/gravity/src/download.rs`, `crates/fenrir/src/{gravity,service}.rs`,
`crates/encrypted-upstream/src/tls.rs`, `deploy/README.md`

**Estimated scope:** M

### - [x] Checkpoint AA: DoH, no leaks
- [x] Gate passes. **Felix decided G7-2: yes** (decision-log #136). Was: Felix decides G7-2 (encrypted by default?). If yes, change the default, SPEC D2
      and the example config together
- [ ] Felix reviews → push

## Phase AB: Close M7

### - [x] M7.9 Packet capture and live checks on the VM

**Description:** The SPEC §6.1 demo for M7, on the VM from M5.15 in place of the Pi. **Uses the
internet (Quad9).**

**Acceptance criteria:**
- [x] `tcpdump` during a cold start, normal use, a list update and an upstream outage shows no port
      53 traffic to the internet. Traffic to the router for conditional routes is listed separately
- [x] The static build finds the system certificates, and names `ca-certificates` if they're missing
- [ ] Booting with a wrong clock recovers as M7.8 describes: **open, needs a real Pi.** The VM shares the
      Mac's clock (decision-log #134)

**Verification:**
- [x] A script in `bench/` repeats the capture and fails on any port 53 packet to a public address

**Dependencies:** M7.8

**Files likely touched:** `bench/vm-encrypted.sh`, `deploy/README.md`

**Estimated scope:** S

### - [x] M7.10 M7 closeout

**Description:** Record what encryption costs and close the milestone.

**Acceptance criteria:**
- [x] Latency of plaintext and DoH to Quad9 is recorded for a new and a reused connection,
      plus memory and binary size
- [x] Gate passes on macOS and Linux, the static ARM64 build runs, each fuzz target runs 10 minutes
      clean, and the docs match the code

**Verification:**
- [x] `bench/results/<date>-M7.md` holds commands and results, with the Pi clearly deferred

**Dependencies:** M7.9

**Files likely touched:** `bench/results/*-M7.md`, `tasks/{plan,todo}.md`, `decision-log.md`

**Estimated scope:** S

### - [x] Checkpoint AB: M7 done
- [x] No plaintext DNS reaches the internet from the VM. Pi still deferred
- [ ] Felix reviews → push
