# Module spec: daemon (M1 scope)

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

**Deferred to M5:** SIGHUP reload, graceful drain (≤ 2 s), privilege drop, systemd unit,
the HTTP API and CLI subcommands other than `serve`.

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
servers = ["9.9.9.9", "149.112.112.112", "2620:fe::fe"]  # D2; "ip" or "ip:port", default port 53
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
