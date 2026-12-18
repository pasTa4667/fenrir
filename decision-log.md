# Decision log: autonomous M1 run

Decisions taken without asking during the autonomous M1 run (`/build auto`, 2026-12-17).
Felix asked for them to be logged here instead of stopping, for review after M1.
Each entry: what was decided, why, and where it lives. Newest last.

**Approved by Felix on 2026-12-17:** every entry below and checkpoints C–F. Follow-ups: the
push and hosted CI were approved the same day; the TCP pipelining proposal in #33 is M2's
first task (tasks/todo.md).

| # | Task | Decision | Why / where |
|---|---|---|---|
| 1 | M1.10 | Felix's "I approve the current outstanding decisions" is recorded as approval of SPEC-upstream §11 (1–9), plus the matching ARCHITECTURE §7 and SPEC-dns-wire §5 edits. | Commit `docs(upstream): …` |
| 2 | all | **No pushes.** Checkpoints C–F say "Felix has reviewed → push". Pushing can't be undone with `git revert`, and the review hasn't happened, so every checkpoint's push and hosted-CI check is left for Felix. | tasks/todo.md checkpoint notes |
| 3 | all | Felix's per-chunk review gate is replaced by this log; each task is committed once its gate passes. | `/build auto` |
| 4 | M1.11 | tokio `test-util` feature enabled **as a dev-dependency only** (upstream, later dns-server/fenrir tests). SPEC §3 doesn't list it, but the approved specs require `tokio::time::pause`, which needs it. | crates/upstream/Cargo.toml |
| 5 | M1.11 | Paused-clock tests only where nothing must arrive over a socket after a timer fires. On macOS, loopback delivery is asynchronous, and tokio auto-advances a paused clock as soon as the runtime idles, so a reply in flight can lose to a timeout. Multi-step timing tests (failover etc.) use real time with short timeouts instead; `FakeUpstream::wait_for_queries` waits in real time. | testkit, upstream tests |
| 6 | M1.11 | `UdpTransport` exposes `mismatched()` (count of ignored datagrams, SPEC-upstream §3) as a plain method; a query shorter than a header is `UpstreamError::Io(InvalidInput)` instead of a new variant. | crates/upstream/src/udp.rs |
| 7 | M1.11 | FakeUpstream's forged replies (wrong ID/question/port, oversize) answer `192.0.2.66` instead of `192.0.2.1`, so accepting one fails a test. It also echoes an OPT (payload 1232, DO copied) when the query had one. | crates/testkit/src/fake_upstream.rs |
| 8 | M1.12 | `Forwarder::new` keeps the spec's `-> Self`: it uses only the first 255 upstreams, and with none every query is `AllFailed`. The daemon's config check rejects both cases. Also exposes `upstreams()`. | crates/upstream/src/forwarder.rs |
| 9 | M1.12 | Interim selection (until M1.22's health): first upstream not yet tried in this round and not failed fast; when all were tried, a new round starts. | same |
| 10 | M1.13 | **SPEC-daemon.md written and used without your approval** (its §9 lists 5 decisions): config keys/defaults with millisecond durations; behavior table (NOTIMP for opcode ≠ 0, REFUSED for TSIG/SIG(0)-signed queries and AXFR/IXFR, SERVFAIL on every resolve error, all else forwarded); `crates/fenrir` as lib + bin; SIGTERM = SIGINT. Please review it first. | SPEC-daemon.md |
| 11 | M1.13 | New dns-wire API `QueryView::is_signed()` (set by the M1.15 RR walk) so the daemon can refuse signed queries, as SPEC-dns-wire §5 required ("settle their daemon response in SPEC-daemon"). Added to SPEC-dns-wire §3/§4. | SPEC-dns-wire.md |
| 12 | M1.13 | The reply's RD bit is the upstream's (always 1), not the client's: copying it would need another wire edit for a cosmetic difference. | SPEC-daemon §5 |
| 13 | M1.14 | M1.14 split into two commits (config + handler, then wiring + e2e) to keep chunks reviewable. | git log |
| 14 | M1.14 | `deploy/fenrir.dev.toml` uses `log.level = "debug"` and the full Quad9 trio. | deploy/fenrir.dev.toml |
| 15 | M1.15 | **Pointer hardening beyond the approved spec:** a compression pointer's target name must end before the pointer (RFC 9267 §2, as hickory does). Reported as the existing `NameError::NonBackwardPointer` (no new variant). Found by the differential sweep; legitimate encoders never violate it. | name.rs, SPEC-dns-wire §2/§7 |
| 16 | M1.15 | A truncated RR owner reports `ParseError::Name(NameError::Truncated)` (like the question), not `ParseError::Truncated`. | rr.rs |
| 17 | M1.15 | `write_formerr` includes an OPT for any TYPE=41 record whose envelope was complete before the walk failed (also duplicate/non-root/outside-additional), DO from the first one. For QDCOUNT=0 it walks from byte 12. | response.rs |
| 18 | M1.15 | New "we reject, hickory accepts" classes (SPEC-dns-wire §7): `TrailingData`, `NonRootOpt` (pointer-to-root owner), `MalformedOption` (hickory accepts an option cut after its code). "We accept, hickory rejects" = RDATA contents, verified by making types/option codes opaque (and opcode UPDATE for empty RDATA). | differential.rs |
| 19 | M1.17 | `strip_opt`/`set_opt_payload` accept a reply with QDCOUNT 0 or 1 (validating the question with the same zero-pointer rule as queries); QDCOUNT > 1 is `QuestionCount`. | response.rs |
| 20 | M1.17 | `ForwardHandler::new` takes the payload size to advertise (`server.max_udp_payload`, default 1232), so the reply OPT and the server's truncation limit agree. | handler.rs |
| 21 | M1.18 | TCP idle/partial-frame tests use real time (200 ms timeout) instead of `tokio::time::pause`, which the todo suggested (see #5). | dns-server tests/tcp.rs |
| 22 | M1.18 | The daemon binds TCP on the UDP listener's resolved address (same port, also for port 0). A TCP reply write gets its own idle-timeout deadline. Handler `Drop` on TCP sends nothing and keeps the connection open. | daemon.rs, tcp.rs, SPEC-daemon §4 |
| 23 | M1.20 | IPv4 replies set `ipi_spec_dst` = received destination with `ipi_ifindex` = 0 (not the received interface), because XNU uses the source address only without an interface; IPv6 echoes both. Broadcast/multicast destinations fall back to kernel source selection. | pktinfo.rs, SPEC-dns-server §7 |
| 24 | M1.20 | Linux-only tests were verified locally in Docker (`rust:1.97-slim`); hosted CI still needs the push. | — |
| 25 | M1.21 | `Server::new` keeps its signature and defaults to `ClientAcl::system()` (loopback + host subnets); `Server::with_acl` takes an explicit ACL. If `getifaddrs` fails there, only loopback is allowed until a refresh works. The daemon instead fails at startup if it can't read the interfaces. | lib.rs, acl.rs |
| 26 | M1.21 | Added `ClientAcl::deny_loopback()` (and `IpNet::new/contains`, `InvalidIpNet`) beyond the spec sketch: the spec's test "an ACL without loopback refuses 127.0.0.1" needs a way to build one. It can only refuse more. | acl.rs |
| 27 | M1.21 | ACL refresh uses `tokio::time::Instant` (paused in unit tests) rather than an injected clock; nothing there touches sockets, so pausing is safe. | acl.rs |
| 28 | M1.22 | **Spec change:** the adaptive attempt timeout doubles per consecutive failure, capped at 1.5 s (RFC 6298 §5.5). The approved formula alone could lock out an upstream whose RTT rose above its timeout forever. Attempts cut short by the total deadline don't count as failures. | health.rs, SPEC-upstream §6 |
| 29 | M1.22 | Selection randomness uses `SmallRng` (not a CSPRNG; IDs/ports still use `rand::random`). `Forwarder::with_seed` makes it reproducible for tests. | forwarder.rs |
| 30 | M1.24 | Fuzz corpora stay local (gitignored, as decided in M1.7); `dns_response_walk` was seeded with 4 hand-built replies for this run. | fuzz/ |
| 31 | M1.25 | Installed `dnsperf` with Homebrew (plan §8 prerequisite). Homebrew also upgraded `openssl@4` and `python@3.15` as dependencies. | your Mac |
| 32 | M1.25 | The dnsperf runs go through Quad9 (no cache in M1), so the load was capped at 100 QPS UDP / 50 QPS TCP to avoid hammering a public resolver. Latency is mostly the internet round trip. | bench/results/2026-12-17-M1.md |
| 33 | M1.25 | **Review needed:** dnsperf over TCP shows head-of-line blocking (avg 2.9 s), because SPEC-dns-server decision 5 processes a connection's queries sequentially. Stub clients (`dig +tcp`) are unaffected. Not changed: it's an approved design whose "revisit with data" moment is now. Proposal: process pipelined queries concurrently, up to a small per-connection cap, writing replies as they finish (RFC 7766 §6.2.1.1). | SPEC-dns-server §11a |
| 34 | M1.25 | `Daemon::stats()` from SPEC-daemon §4 was not built (nothing reads it before the M5 API); the spec now says so. | SPEC-daemon §4 |

# Decision log: autonomous M2 run

Decisions taken without asking during the autonomous M2 run (`/build auto`, started
2026-12-17). Felix approved "the current outstanding decisions" (the module-spec decisions
listed in plan §10.5, settled by the spec tasks M2.2, M2.6 and M2.12) and asked for every
other decision to be logged here for review after M2. Same rules as the M1 run (#2, #3): no
pushes, and each task is committed once its gate passes.

**Approved by Felix on 2026-12-18:** every entry below (#35–#58) and checkpoints G–J; pushed
the same day (daaf701).

| # | Task | Decision | Why / where |
|---|---|---|---|
| 35 | all | **No pushes** at checkpoints G–J (same reason as #2). Every checkpoint's push and hosted-CI check is left for Felix. | tasks/todo.md checkpoint notes |
| 36 | M2.1 | Per-connection cap **16**, as `ServerOptions::tcp_queries_per_connection` only (not a `fenrir.toml` key: nothing needs to tune it yet; 0 is treated as 1). Mechanism: `JoinSet::spawn_local` plus a `select!` loop; no new crate. | SPEC-dns-server §6, §9 |
| 37 | M2.1 | EOF **inside** a partial frame is treated like EOF between frames: the partial frame is discarded, queries in flight still finish and get their replies. A §4 close rule (bad length, QR=1), read/write error or write timeout cancels everything in flight. Server-generated replies (FORMERR, BADVERS, REFUSED) are written inline, not as tasks, so they don't use a cap slot. | SPEC-dns-server §6 |
| 38 | M2.1 | The idle timeout runs only while nothing is in flight and restarts on each completed frame or finished query. The M1 test "two queries answered in order" became "both answered" (matched by ID): out-of-order replies are now allowed by the spec, not a weakened assertion. | tests/tcp.rs |
| 39 | M2.2 | **ADR-002 and SPEC-blocklist written and used without a separate review** (Felix's blanket approval of the outstanding decisions). Its §9 settles the plan §10.5 blocklist rows: seeds A/B; **1,024 adlists** max and **65,536** distinct sets, both typed build errors; checksum verified on **every** open; a missing file is `OpenError::NotFound`; `lookup` returns a 128-byte `AdlistSet` by value; the builder takes already-normalized names and rejects only obvious violations. Please review the spec first. | SPEC-blocklist.md, docs/adr/002-gravity-file.md |
| 40 | M2.2 | **Format change vs ARCHITECTURE §5.2:** the set width W (u64 words per set) is stored in the header at offset 36 (taken from the reserved bytes), and zero padding aligns the set table to 8 bytes. §5.2 updated. | ARCHITECTURE.md §5.2 |
| 41 | M2.3 | `BlocklistBuilder::build` returns the file image (`Vec<u8>`) and `write_atomic(path, bytes)` is a separate function, so tests and `from_bytes` need no files. The builder's normalization check is a cheap shape check (empty, > 253 bytes, uppercase, leading/trailing/double dot); full validation is the caller's (dns-wire). | crates/blocklist/src/build.rs |
| 42 | M2.4 | `clippy::indexing_slicing` is denied in `fenrir-blocklist` too (beyond SPEC §8's list): the mapped file is untrusted input, as corrupt as a packet can be. A set id ≥ M (possible only in a crafted file with a valid checksum) reads as the empty set instead of an error. | crates/blocklist/src/lib.rs, read.rs |
| 43 | M2.5 | Checkpoint H's Linux check ran in Docker as root, where a read-only directory is writable: `failed_write_leaves_the_old_file_intact` now detects that (a probe file can be created) and skips with a message instead of failing. Hosted CI runs as a normal user and still exercises it. | crates/blocklist/src/build.rs |
| 44 | M2.3–M2.5 | Chunks over ~300 lines: M2.3 (≈600 incl. tests, half of it tests) and M2.4 (≈520, ≈60 % tests) were not split, because the per-chunk review is replaced by this log and each is one coherent unit (builder, reader). | git log |
| 45 | M2.6 | **SPEC-policy and the SPEC-dns-wire §5a/§5b amendment written and used without a separate review.** Please review SPEC-policy §9 and §8 (Pi-hole parity) first. | SPEC-policy.md, SPEC-dns-wire.md |
| 46 | M2.6 | **Interface change vs ARCHITECTURE §7:** `Decision` is `Forward(ForwardReason) \| Block(BlockReason)`; no `route` (M4, conditional forwarding) and no `mode` in `Block`. The mode is applied by a separate `PolicySnapshot::blocked_answer(reason, qtype, local)`, because only the pipeline knows the arrival address. | SPEC-policy §2 |
| 47 | M2.6 | **Pi-hole deviations** (SPEC §1.2 says to ask first; logged instead): `IP` mode with no address of the needed family → NODATA, where FTL looks up the arrival interface's other-family address (per-query `getifaddrs` on the hot path); `force4`/`force6` cover dual stack. A blocked QCLASS ≠ IN query gets NODATA instead of IN address records. A bad regex fails the snapshot build (FTL skips it with a warning); in M2 that means `fenrir serve` refuses to start with a config error. | SPEC-policy §4, §6, §8 |
| 48 | M2.6 | Regex lists keep a `RegexSet` (fast "any match?") **and** the individual `Regex`es (first-match index only on a hit), because `RegexSet::matches` allocates its result; `regex-automata` directly would need approval. New dns-wire API `NameBuf::from_text` with a separate `TextNameError` (the wire `NameError` stays wire-only, SPEC-dns-wire §2). | SPEC-policy §3, SPEC-dns-wire §5b |
| 49 | M2.12 | **Capability-map change** (SPEC §11 "ask first"; logged instead): `fenrir-pipeline` depends on `fenrir-dns-server`, because the approved plan has `Pipeline` implement the server's `Handler` trait. No cycle (dns-server depends only on dns-wire). The alternative was a ~10-line adapter in the daemon; rejected because the plan says the pipeline *is* the handler. SPEC §6 and the ARCHITECTURE §2 diagram updated. | SPEC.md §6, SPEC-pipeline §1 |
| 50 | M2.12 | **SPEC-pipeline and the SPEC-daemon §10 amendment written and used without a separate review.** Config shape: `[storage] data_dir` (default `/var/lib/fenrir`), `[blocking]` with `enabled`, `mode`, `force4/6`, `ttl`, `ede`, four manual arrays, `[blocking.special]`, `[[blocking.adlists]] path + kind`. Relative paths resolve against the config file's directory. A **missing list file fails startup**; invalid lines are counted and logged. Lists are compiled **before** the runtime starts, so no blocking file I/O runs on the runtime thread; `Daemon::bind` now takes the policy (signature change from M1). | SPEC-daemon §10, SPEC-pipeline |
| 51 | M2.12 | List-file comment prefixes `#`, `!`, `;`, `[` (FTL's set, D1 §2) instead of only `#` as the plan said; inline comments aren't supported (such a line is invalid). | SPEC-daemon §10.2 |
| 52 | M2.14 | macOS ships dig 9.10.6, which prints EDE as raw `OPT=15: 00 0f 67 72 61 76 69 74 79 ("..gravity")` instead of `EDE: 15 (Blocked): (gravity)`. The bytes are right (INFO-CODE 15 + text); the demo script says so instead of installing a newer BIND (`brew install bind` would give the pretty form). | bench/results M2 demo |
| 53 | M2.14 | `Daemon::bind` gained a `policy` parameter (SPEC-daemon §10.3), so the M1 end-to-end tests call a shared helper `tests/common::bind` that builds the policy into a temp data dir. Only the bind call changed; every M1 assertion is as it was. | crates/fenrir/tests/ |
| 54 | M2.14 | `deploy/fenrir.dev.toml` writes `gravity.bin` to `target/fenrir-dev` (gitignored), and its example list blocks `doubleclick.net` (exact and `\|\|…^`), `googlesyndication.com`, `adnxs.com` and `ads.example.com`; plus one exact and one regex deny entry for the demo. | deploy/ |
| 55 | M2.15 | **Unintended Quad9 load (my mistake):** the first dnsperf runs against the synthetic 1M config used `bench/queries/m2-blocked.txt`, whose names that config doesn't block, so about 150k queries in 25 s (≈ 6k QPS, 13 distinct names, coalesced in flight) went to Quad9 instead of the 100 QPS cap of #32. Caught from the 17 ms latency; the recorded runs use names from the synthetic list only. | bench/results/2026-12-17-M2.md |
| 56 | M2.15 | **RSS with a 1M gravity depends on the allocator:** 78 MiB on macOS (malloc caches freed large blocks), 33 MiB on Linux glibc, **11.6 MiB on musl** (the Pi target), all measured. The compile temporaries (31 MB list text, 16 MB pairs, 10 MB image) cause it. Not optimized now (measure first, SPEC §7.1.1): musl meets SPEC §12.2's < 30 MB. If the Pi run in M3 or glibc users need it, stream the list file instead of reading it whole. | bench/results/2026-12-17-M2.md |
| 57 | M2.15 | The `dns_query_parse` fuzz target now also runs `write_blocked` (all answer kinds) and the `NameBuf::from_text` round trip, and ran 10 minutes. `dns_response_walk` didn't change in M2 and wasn't rerun. Fuzzing isn't listed in M2's plan, but SPEC §9 asks for it before a milestone closes. | fuzz/fuzz_targets/dns_query_parse.rs |
| 58 | M2.15 | Release binary grew from 1.35 MiB to 2.31 MiB (regex is most of it); still far under SPEC §12.2's 15 MB. Linux musl build checked in Docker (it compiles and runs). | bench/results/2026-12-17-M2.md |

# Decision log: autonomous M3 run

Decisions taken without asking during the autonomous M3 run (`/build auto`, 2026-12-18).
Felix asked for M3 to be implemented in one run, with every decision taken by the agent and
logged here instead of stopping. Same rules as the M1/M2 runs: one commit per task once its
gate passes.

| # | Task | Decision | Why / where |
|---|---|---|---|
| 59 | all | Felix's instruction is taken as approval of the M3 plan (plan §11) and of the M3 specs written on the way. **No pushes at checkpoints K and L** (as #2/#35): pushing can't be undone, and the review hasn't happened. Felix's "push the latest changes" was done once, before M3 started (M2 + the checkpoint marks). | tasks/plan.md §11 |
| 60 | M3.1 | **CNAME targets are not extracted in M3** (the plan outline put them in the walker). Nothing reads them before M4's CNAME inspection, which adds them to the walker visitor and the entry. | ADR-003, SPEC-cache |
| 61 | M3.1 | **SPEC-cache and ADR-003 written and used without a separate review.** Please review SPEC-cache §8: whole-message entries with lifetime = smallest TTL; byte budget counting the key and bookkeeping, per-entry cap `capacity / 8`; hits report `min(orig, lifetime) − age` (so `max_ttl` caps client TTLs, like dnsmasq); negative caching only with an SOA; **SERVFAIL never cached**; defaults 4 MiB / 1 day / 1 hour; no serve-stale or prefetch. | SPEC-cache.md, docs/adr/003-cache-wire-bytes.md |
| 62 | M3.1 | **Pi not reachable** (no host in `~/.ssh/config`, no `raspberrypi.local`/`fenrir.local`/`pi.local` answer) and running commands on it needs approval (SPEC §11). Everything else in M3 is built first; M3.9's Pi run stops for Felix. | plan §11.1 |
| 63 | Gate G3 | Installed `zig` (Homebrew), `cargo-zigbuild` (cargo install) and the `aarch64-unknown-linux-musl` target: plan §8's M3 prerequisites. | your Mac |
| 64 | M3.1 | `fenrir-pipeline` depends on `tokio` (workspace features, nothing new) to read the clock as `tokio::time::Instant::now().into_std()`, so paused-clock tests can age cache entries. The cache crate itself takes `now: std::time::Instant` and has no tokio dependency. | SPEC-pipeline §3a |
| 65 | M3.1 | New dns-wire API `walk_reply` + `ReplyInfo` and a new `ParseError::MalformedSoa` variant (SOA RDATA whose names don't leave exactly 20 bytes). The cache needs MINIMUM; the walker shares the record walker through a visitor. | SPEC-dns-wire §5c |
| 66 | M3.3 | The per-entry overhead is **620 B** on 64-bit (the key is stored twice, ≈ 262 B each, plus the slot and links), so the 4 MiB default holds about 5,700 entries of a typical 100-byte reply. Accepted for now (measure first): a home LAN's working set is a few thousand names. A compact key (ADR-008 allows it) is the fix if the M3.7/M3.8 numbers ask for more. | crates/cache/src/cache.rs |
| 67 | M3.3 | Spec simplification: LRU eviction doesn't look for expired entries first (an O(n) scan); expired entries leave on their next `get` or at the tail. SPEC-cache §6 updated. | SPEC-cache §6 |
