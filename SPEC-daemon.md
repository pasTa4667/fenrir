# Module spec: daemon (M1 scope, M2 amendment in §10, M3 in §11)

> **Approved by Felix (2026-12-17, with the M1 review).** Written during the autonomous
> M1 run (M1.13); its decisions are listed in §9 and in `decision-log.md`.
> Lives in `crates/fenrir` (binary + library for end-to-end tests). Implements SPEC §6
> (daemon row); ADR-001, ADR-005. Signatures below are contracts, not code to add ahead of
> its task.

## 1. Scope

The daemon reads the config, wires `dns-server` to `upstream` on one `LocalRuntime` and
answers queries through a small `ForwardHandler`. `pipeline` replaces the handler in M2.

| Task | Adds |
|---|---|
| M1.14 | `fenrir serve`, config `[server]` `[upstream]` `[log]`, UDP wiring, `ForwardHandler` |
| M1.17 | Per-client OPT handling of upstream replies (§6) |
| M1.18 | A TCP listener on every `listen` address |
| M1.19 | Upstream transport becomes `Do53` (UDP, TCP on TC=1) |
| M1.21 | `server.extra_networks`, the client ACL |
| M1.22 | Several upstreams by default (the Quad9 trio, D2) |
| M1.23 | The resolver is wrapped in `Coalescing` |
| M2.13 | `ForwardHandler` is replaced by `fenrir_pipeline::Pipeline` (SPEC-pipeline) |
| M2.14 | `[storage]` and `[blocking]` config, list files → `gravity.bin` → policy snapshot (§10) |
| M3.5 | `[cache]` config; the pipeline gets a `Cache` (§11) |

**M5** (§13) adds the HTTP API, the other CLI subcommands, SIGHUP reload and the systemd unit.
The graceful drain (≤ 2 s) came with M4 (§12).

## 2. CLI

`fenrir serve --config <path>` (clap derive). `fenrir --version`, `fenrir --help`.
Exit status 0 after a clean shutdown, 1 with an `anyhow` error chain on stderr otherwise
(config unreadable or invalid, bind failure).

## 3. Config (`toml`, every table `deny_unknown_fields`)

```toml
[server]
listen = ["0.0.0.0:53", "[::]:53"]   # UDP on each; TCP too from M1.18
udp_in_flight = 512
tcp_connections = 64                 # M1.18
tcp_idle_timeout_ms = 10000          # M1.18
max_udp_payload = 1232               # M1.16, 512..=4096
extra_networks = []                  # M1.21, CIDR strings, e.g. "10.8.0.0/24"

[upstream]
servers = ["9.9.9.9", "149.112.112.112", "2620:fe::fe"]  # M1; since M7 the default is these over DoH (§14)
attempt_timeout_ms = 1000
total_deadline_ms = 4000
max_outstanding = 256

[log]
level = "info"   # a tracing-subscriber EnvFilter directive; RUST_LOG overrides it
```

Every key is optional; the values above are the defaults (SPEC-dns-server §9,
SPEC-upstream §5). Durations are integer milliseconds, so no duration-parsing dependency
is needed. Validation at load, each failure naming the key:
`listen` non-empty; `servers` 1..=255 entries; `max_udp_payload` in 512..=4096;
`udp_in_flight`, `tcp_connections`, `max_outstanding` ≥ 1; timeouts ≥ 1 ms and
`attempt_timeout_ms` ≤ `total_deadline_ms`.

`deploy/fenrir.dev.toml`: `listen = ["127.0.0.1:1053"]`, Quad9, `level = "debug"`.

## 4. Runtime wiring (ADR-001, ADR-005)

```rust
pub struct Daemon { /* Server<ForwardHandler<Resolver>>, bound listeners */ }
impl Daemon {
    pub fn bind(config: &Config) -> anyhow::Result<Self>; // inside the runtime
    pub fn udp_addrs(&self) -> Vec<SocketAddr>;
    pub fn tcp_addrs(&self) -> Vec<SocketAddr>;           // M1.18, same ports as UDP
    pub async fn run(self);                               // until dropped
}
pub fn serve(config: Config) -> anyhow::Result<()>;       // LocalRuntime + Ctrl-C
```

Each `listen` address gets a UDP listener and, from M1.18, a TCP listener on the UDP
listener's resolved address, so port 0 (tests) gives one shared port.

`serve` builds `tokio::runtime::Builder::new_current_thread().enable_all()
.build_local(..)`, binds everything before serving (a bind error exits 1 at once), then
runs the listeners until SIGINT or SIGTERM and returns. Tests call `Daemon::bind` + `run`
inside `#[tokio::test(flavor = "local")]` with port 0 and `FakeUpstream`.

Server counters are not exposed by the daemon in M1; the M5 API asks for them by message
(ADR-001).

The resolver is one concrete type (ADR-005): M1 has
`type Resolver = Forwarder<UpstreamTransport>` with
`enum UpstreamTransport { Udp(UdpTransport) }`, which becomes `Do53(Do53Transport)` at
M1.19, and `Coalescing<Forwarder<..>>` at M1.23. As built:
`type Resolver = Coalescing<Forwarder<UpstreamTransport>>` with
`enum UpstreamTransport { Do53(Do53Transport) }`. The `Base`/`Resolver` enums of ADR-005
appear when a second resolver does (M8).

## 5. `ForwardHandler` behavior

> **Since M2.13** this table lives in SPEC-pipeline §3 (rows 1, 2, 4–6 unchanged), and
> §6 below in SPEC-pipeline §4. Kept here as the M1 record.

The server has already applied its rules (SPEC-dns-server §4): size, QR=1, ACL,
FORMERR for malformed queries, BADVERS. The handler sees a valid `QueryView`.

| # | Condition | Reply | Why |
|---|---|---|---|
| 1 | opcode ≠ QUERY (0) | NOTIMP | RFC 1035 §4.1.1; we implement only QUERY (NOTIFY, UPDATE, …) |
| 2 | query carries TSIG or SIG(0) (`QueryView::is_signed`, M1.15) | REFUSED | We rebuild the query, so the signature can't be forwarded or verified (SPEC-dns-wire §5) |
| 3 | QTYPE AXFR (252) or IXFR (251) | REFUSED | Zone transfers aren't forwarded; a sinkhole serves no zones |
| 4 | `resolve` fails (`Timeout`, `AllFailed`, `Overloaded`) | SERVFAIL | RFC 1035 §4.1.1; the client may retry |
| 5 | the reply can't be adjusted (§6 fails, case restore fails) | SERVFAIL | Never send a reply we couldn't make consistent |
| 6 | otherwise | upstream reply: client's ID (`patch_id`), client's question case (`restore_question_case`), OPT per §6 | |

Every other QCLASS, QTYPE and RD=0 is forwarded unchanged: the upstream decides (as
Pi-hole/dnsmasq do). The reply's RD bit is the upstream's (we always send RD=1).
Error replies use `write_error_response`; if that fails (it can only for BADVERS), the
query is dropped. Each query is logged at `trace!` (qname, qtype, outcome); resolve
errors at `debug!`. Server-side truncation (M1.16) applies to the handler's reply.

## 6. EDNS in replies (M1.17, SPEC-upstream §4)

Upstream queries always carry an OPT, so the upstream reply usually has one:
- client sent no OPT → `strip_opt(out)` (RFC 6891 §7). `Err` → SERVFAIL (rule 5).
- client sent an OPT → `set_opt_payload(out, max_udp_payload)`; `Ok(false)` (the upstream
  sent none) is left as is. `Err` → SERVFAIL.

## 7. Logging

`tracing-subscriber` `fmt` to stderr, filter from `RUST_LOG` if set, else `log.level`.
Startup logs the config path, every bound address and the upstreams at `info!`.

## 8. Verification

- **Unit (`config`):** defaults from an empty file; every validation error; unknown key
  rejected; `"ip"` gets port 53, `"ip:port"` and `"[v6]:port"` keep theirs.
- **Unit (`handler`):** each row of §5 with a fake `Resolve` (no sockets).
- **M1.14 `tests/forward_udp.rs`:** daemon in-process on `127.0.0.1:0` with FakeUpstream:
  the answer carries the client's ID and question case; a silent upstream gives SERVFAIL
  (short timeouts); garbage gets FORMERR or a drop; opcode NOTIFY gets NOTIMP. From M1.23:
  five concurrent clients asking the same name cause one upstream query.
- **M1.17:** non-EDNS client gets no OPT; DO=1 client gets an OPT with DO and payload 1232.
- **M1.19:** a TC-only upstream answer reaches a TCP client in full.
- **Manual:** `cargo run -p fenrir -- serve --config deploy/fenrir.dev.toml`, then
  `dig @127.0.0.1 -p 1053 example.com A`.

## 9. Decisions (approved)

1. Config keys and defaults as in §3; durations in milliseconds; upstream `"ip"` defaults
   to port 53.
2. Behavior table §5: NOTIMP for opcode ≠ 0; REFUSED for signed queries and AXFR/IXFR;
   SERVFAIL for every resolve error; everything else forwarded.
3. Signed-query detection is a new dns-wire `QueryView::is_signed()` at M1.15
   (SPEC-dns-wire §4).
4. `crates/fenrir` is a library + binary, so end-to-end tests drive `Daemon` in-process.
5. SIGTERM ends `serve` like SIGINT (no drain until M5).


## 10. M2 amendment: blocking config and startup (M2.12)

> **Status: approved under Felix's blanket approval for the autonomous M2 run;** review
> with `decision-log.md`. Settles the daemon rows of plan §10.5.

### 10.1 Config

```toml
[storage]
data_dir = "/var/lib/fenrir"      # gravity.bin lives here; created if missing

[blocking]
enabled = true
mode = "NULL"                     # NULL | IP | IP-NODATA-AAAA | NXDOMAIN | NODATA
# force4 = "192.168.1.2"          # IP modes: answer A with this instead of the arrival address
# force6 = "fd00::2"              # IP modes: answer AAAA with this
ttl = 2                           # seconds, address records
ede = "text"                      # none | code | text
allow = []                        # exact allowlist ("good.example.com")
deny = []                         # exact denylist
allow_regex = []                  # regex allowlist (Rust regex, case-insensitive)
deny_regex = []                   # regex denylist

[blocking.special]                # SPEC §1.2 special domains, all on by default
mozilla_canary = true
icloud_private_relay = true
designated_resolver = true

[[blocking.adlists]]              # one entry per list file = one adlist (Q7, D1 decision 2)
path = "lists/dev-block.txt"      # relative paths: relative to the config file's directory
kind = "block"                    # block | allow ("antigravity")
```

Every key is optional; the values above are the defaults (`adlists = []`). Validation at
load, each error naming the key: `mode`, `ede` and `kind` must be one of their values
(serde enums, `deny_unknown_fields`); `ttl` ≤ 86,400; at most 1,024 adlists (the
blocklist's limit, SPEC-blocklist §7); `force4`/`force6` must parse as addresses of
their family. Exact and regex entries are checked when the snapshot is built (SPEC-policy
§6): an invalid one stops startup with an error naming it.

Relative `path` and `data_dir` values are resolved against the config file's directory by
`Config::load` (`from_toml` leaves them as written, for tests), so `fenrir serve
--config deploy/fenrir.dev.toml` works from any working directory.

### 10.2 List files (M2 stand-in for M4's gravity, Q7)

One entry per line, trimmed. Blank lines and lines starting with `#`, `!`, `;` or `[` are
skipped (comments and ABP headers, as FTL's parser, D1 §2). Then:

| Line | Block file | Allow file |
|---|---|---|
| `example.com` | exact entry | exact entry |
| `\|\|example.com^` | suffix entry (domain + subdomains) | invalid |
| `@@\|\|example.com^` | invalid | suffix entry |
| anything else | invalid | invalid |

Names go through `NameBuf::from_text` (lowercase, one trailing dot dropped). Invalid lines
are counted, not fatal: one `warn!` per file with the count and the first invalid line.
Adlist ids are the config order (0, 1, …); `kind` puts each id into the snapshot's block
or allow mask.

### 10.3 Startup order (ARCHITECTURE §8)

`serve` does, before starting the runtime (it's blocking file I/O, SPEC §11):
1. load and validate the config;
2. read every list file, build `gravity.bin` with `BlocklistBuilder`, write it with
   `write_atomic` to `<data_dir>/gravity.bin` (creating `data_dir`), then
   `Blocklist::open` it (mmap);
3. build the `PolicySnapshot` (manual lists, regexes, masks, mode, special domains) and
   wrap it in `Arc<ArcSwap<_>>`;
4. log one `info!` line: entries, adlists, invalid lines, build time.

Then, inside the runtime: `Daemon::bind(&config, policy)` builds the resolver and the
`Pipeline` and binds every socket; `run` serves. With no adlists, an empty `gravity.bin`
is still written and mapped, so the code path is the same.

**Missing list file (decided): startup fails** with an error naming the file. In M2 every
list is a local file the operator named, so a missing one is a typo, and silently
serving without it would weaken blocking. (M4's downloaded lists keep the last good copy
instead.) Reloading (SIGHUP) is M5.

```rust
pub fn build_policy(config: &Config) -> anyhow::Result<Arc<ArcSwap<PolicySnapshot>>>;
impl Daemon {
    pub fn bind(config: &Config, policy: Arc<ArcSwap<PolicySnapshot>>) -> anyhow::Result<Self>;
}
```

`deploy/fenrir.dev.toml` gains `[storage] data_dir = "../target/fenrir-dev"` and one
block adlist `lists/dev-block.txt` (`deploy/lists/dev-block.txt`).

### 10.4 Tests (M2.14)

- **Unit (`config`):** defaults; each new validation error; unknown keys; relative paths
  resolved by `load`.
- **Unit (`lists`):** every row of §10.2; comments and blank lines; the invalid count.
- **End-to-end `tests/blocking.rs`** (daemon in-process, temp data dir, `FakeUpstream`):
  a listed domain → `0.0.0.0` (A) and `::` (AAAA) with EDE `gravity`; `||d^` blocks a
  subdomain and an allow-file entry beats it; exact deny and regex deny from the config;
  an unlisted domain still goes to `FakeUpstream`; `use-application-dns.net` → NXDOMAIN;
  a blocked answer over TCP; a missing list file fails startup.

### 10.5 Decisions (M2.12)

1. Config shape: `[[blocking.adlists]]` with `path` + `kind`; manual lists as four arrays
   in `[blocking]`; `[storage] data_dir`, default `/var/lib/fenrir` (dev:
   `target/fenrir-dev`). Relative paths are relative to the config file.
2. A missing list file fails startup; invalid lines are counted and logged, not fatal.
3. List files and `gravity.bin` are compiled before the runtime starts (no blocking I/O
   on the runtime thread); `Daemon::bind` takes the ready policy.

### 10.6 As built (M2.14)

- Config types: `StorageConfig`, `BlockingConfig`, `BlockingModeConfig`, `EdeConfig`,
  `SpecialConfig`, `AdlistConfig`, `AdlistKind` (`crates/fenrir/src/config.rs`).
- `build_policy` and its list parser were M2's stand-in for gravity. Only tests used them after M4,
  so M5.13 removed them.
  Its log line: `gravity loaded entries=… adlists=… invalid=… gravity_bytes=… build_ms=…
  enabled=…`.
- The M1 end-to-end tests bind through `tests/common::bind`, which compiles the policy into
  a temporary data dir (decision-log #53).
- 1M-domain gravity: compile 169–224 ms, startup to first answer 234 ms on the Mac; RSS
  after startup 11.6 MiB with musl (`bench/results/2026-12-17-M2.md`).

## 11. M3 amendment: `[cache]` (M3.5)

> Added under Felix's instruction for the autonomous M3 run (decision-log).

```toml
[cache]
size = 4194304          # byte budget (SPEC-cache §4); 0 turns the cache off
max_ttl = 86400         # s, cap on a positive entry's lifetime
negative_max_ttl = 3600 # s, cap on an NXDOMAIN/NODATA entry's lifetime (RFC 2308 §5)
```

Every value is valid (0 disables, or makes every entry of that kind uncacheable), so there is
no extra validation. `Daemon::bind` builds `Cache::new` from it and passes it to
`Pipeline::with_cache`. The startup log line `forwarding` gains `cache_bytes`.

## 12. M4 managed startup and lifecycle

Production serve acquires an exclusive std File lock on data_dir/daemon.lock before
opening the writer. Offline gravity update uses the same lock; do not remove the lock
file (the lock is on its inode). Seed entities once from old blocking TOML, or optional
[storage] seed = "managed.toml". Later restarts load SQLite, never overwrite managed state.
The seed file has arrays groups/adlists/clients/domains/records/routes matching SPEC-store;
group membership uses integer bit masks (1 = default, 2 = group 1). Omitted arrays are empty
except the default group. Resolve source paths relative to the seed file. URL sources
remain HTTP(S) URLs, never interpreted as filesystem paths. Never write arbitrary SQL.

Seed parsing, SQLite reads, snapshots and file work occur before the runtime or on
blocking workers. Preserve the existing config's blocking mode/special switches. New
server keys rate_count=1000, rate_interval_secs=60, rate_clients=4096 validate before bind.
[maintenance] hostname="fenrir", gravity_interval_secs=86400, flush_interval_secs=60,
retention_days=30, query_ring=100000 expose lifecycle limits. Nonzero bounded values;
rate_count=0 explicitly disables only the rate limiter for benchmarks.

Startup maps valid last-good gravity without a network request; with none, compile the
initial sources before binding. Scheduled updates download asynchronously, read/compile/
validate off-runtime and swap a complete snapshot while serving. Failure preserves active
policy. Shutdown stops listeners, waits up to 2 seconds for admitted handlers, closes/
drains query logging, joins its writer off-runtime and reports final flush errors.
M5's additions are in §13.

## 13. M5 amendment: live management

> Written for M5.1, approved by Felix. Built in M5.2–M5.14. API and CLI: SPEC-api.

### 13.1 One owner for live state

A **manager** task on the runtime thread owns the managed state, the mapped gravity, the policy
`ArcSwap` and the resolver table. It handles one thing at a time: an API request, a finished
gravity download, a timer, or SIGHUP. Nothing else publishes a policy.

An edit runs in this order, and a failure at any step changes nothing:
1. apply the `Edit` to a copy of the state (a pure function, so it's easy to test);
2. build the complete policy from the copy, on the blocking pool;
3. save the copy with the store's existing `replace`, and wait for the commit;
4. publish the policy and the resolver table together, with no `.await` in between.

Step 4 is enough to keep routes consistent: the pipeline also has no `.await` between choosing a
route and looking up its resolver, so no query can see one without the other. The table keeps the
existing resolver, with its health data, where the servers didn't change. Queries in flight hold
their own reference to the old one.

This replaces M4's scheduled update, which published a policy built from the state at startup and
would have undone every later edit.

### 13.2 Adlist IDs

An adlist's ID is its bit in `gravity.bin`. A new list that got a removed list's ID would inherit
its entries until the next update. So a new list gets the lowest ID that is in none of: the current
state, the active gravity (`Blocklist::adlists()`), and an update in progress. This needs no extra
storage and also holds after a restart. A list's URL never changes; the CLI removes and adds.

### 13.3 Startup and gravity updates

- **DNS starts first.** Without a usable `gravity.bin` (missing or damaged), the daemon serves with an empty blocklist,
  logs a warning, and starts an update at once. Manual rules, local records and routes work from the
  first query. M4 downloaded before binding, so a Pi that uses itself as DNS server could never start.
- **One update at a time.** A request during an update joins it. If an edit adds or enables a list
  meanwhile, one more update follows.
- **Edits don't wait for downloads.** An update works on a copy of the adlists. When it's done, the
  manager builds the policy from the state *at that moment*.
- **Failing lists** are handled as in SPEC-gravity ("Failing lists, M5"). If any list failed, the
  next try comes after 1 minute, doubling up to `gravity_interval_secs`.
- **Pausing** (`blocking off`) rebuilds the policy with blocking disabled, overriding
  `blocking.enabled` until the time is up, `blocking on`, or a restart. Later edits and updates
  keep the override.

### 13.4 Reload

SIGHUP reads and validates the config file again, then applies **two tables only: `[upstream]` and
`[blocking]`**. An invalid file changes nothing and is logged. If another table differs, one warning
says a restart is needed; a restart takes under a second.

Lists and rules in `[blocking]` are still only imported on the first start (§12). SIGHUP doesn't
re-read interface addresses, because the ACL already does that by itself (ADR-007).

`fenrir check-config` runs the same load and validation, then exits with 0 or 1.

### 13.5 Config

```toml
[api]
port = 8053   # always on 127.0.0.1 (ADR-009)
```

If the port can't be bound, startup fails, as it does for DNS. The API stops accepting requests
as soon as shutdown begins.

### 13.6 Running as a service

- `deploy/fenrir.service` runs as the user `fenrir`, with `CAP_NET_BIND_SERVICE` as its only
  capability, `StateDirectory=fenrir`, a read-only system, and restart on failure. `ExecReload`
  sends SIGHUP.
- **`fenrir serve` refuses to run as root** and says how to run it instead. SPEC §10 used to describe
  dropping root after binding. That needs a different startup order, a user lookup and root-only
  tests, for a case the unit never uses. Containers use `--user`.
- No readiness message to systemd: DNS starts without waiting for downloads, and no other unit
  depends on it.
- systemd never gives up restarting it (`StartLimitIntervalSec=0`): a cause such as an address that
  isn't there yet at boot may take longer than systemd's usual five attempts.

## 14. M7 amendment: encrypted upstreams

> Written for M7.1. Transport: SPEC-encrypted-upstream. Decisions: ADR-010.

- **Config:** an entry of `upstream.servers` is `"IP"`, `"IP:port"` (both plaintext) or
  `"https://HOST/PATH#IP"` (DoH). A port goes into the URL. A missing IP, or a mix of plaintext and
  encrypted servers, is refused at load, so `check-config` explains it.
- **Conditional routes** accept plaintext servers only.
- **Transports are created on the blocking pool,** because reading the system's certificates is file I/O.
  `Resolver::table` is `async` for that; it still changes nothing until it's published.
- **Lookups for adlists:** the downloader sends host names to a small task that asks the resolver table:
  the conditional route if one matches, else the default upstreams. It asks for A and AAAA. It skips the
  policy, so Fenrir's own rules can't block a list's host. Local records and `/etc/hosts` aren't used:
  for a list in the LAN, write its IP address or add a route.
- **Default:** Quad9's three addresses over DoH, `"https://dns.quad9.net/dns-query#9.9.9.9"` and so on
  (D2, G7-2). Plaintext only when it's configured.
- **Status** shows each upstream as written in the config, its last error, and "not encrypted" for a
  plaintext default upstream.
