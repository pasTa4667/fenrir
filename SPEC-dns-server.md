# Module spec: dns-server

> **Approved by Felix (M1.8),** including every decision in §12.
> Package `fenrir-dns-server`, `crates/dns-server`. Implements SPEC §6; ADR-001 and ADR-007.
> Signatures below are contracts, not code to add ahead of its task.

## 1. Scope and invariants

The server receives DNS queries over UDP and TCP, decides which bytes are worth
answering at all, hands well-formed queries to a `Handler`, and sends back what the
handler writes. It knows nothing about blocking, caching or upstreams.

| Task | Adds |
|---|---|
| M1.9 | `Handler`/`Request`/`Outcome`, `Server`, UDP listener, stats, `testkit` |
| M1.16 | BADVERS, UDP payload limit and truncation (TC) |
| M1.18 | TCP listener (RFC 7766) |
| M1.20 | Reply from the arrival address (`IP_PKTINFO` / `IPV6_RECVPKTINFO`) |
| M1.21 | Client ACL (ADR-007) |
| M2.1 | Concurrent pipelined TCP queries (RFC 7766 §6.2.1.1) |
| M4 | Per-client rate limit; server-side outcome events for the query log |

Invariants: all state is runtime-local (ADR-001), no locks, no `Send` bounds.
Everything is bounded: in-flight UDP tasks, TCP connections, message sizes, idle time.
Network input never panics: `clippy::indexing_slicing` is denied in this crate.
A server-generated reply (FORMERR, REFUSED, BADVERS, truncated) is never larger than
the query it answers, apart from a minimal 11-byte OPT when the query itself carried one.
Per-query logs are `trace!`; I/O errors are `debug!`; binding is `info!`.

## 2. Runtime contract (ADR-001)

Listeners run on one tokio `LocalRuntime` (current-thread scheduler, `spawn_local`
without a `LocalSet`). `Server::bind_*` must be called inside that runtime (it registers
sockets with its reactor). `run()` futures and every task they spawn are `!Send`.
Tests use `#[tokio::test(flavor = "local")]`.

## 3. Interface (M1.9; TCP binding M1.18)

```rust
/// What the server hands to the hot path. The server has already parsed the query.
#[derive(Debug)]
pub struct Request<'a> {
    pub query: QueryView<'a>, // header + question (+ EDNS after M1.15), borrows the packet
    pub client: SocketAddr,
    pub local: IpAddr,        // arrival address (§7); before M1.20 the listener's bound IP
    pub protocol: Protocol,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol { Udp, Tcp }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome { Reply, Drop }

#[allow(async_fn_in_trait)] // single-threaded by design: no Send bound wanted (ADR-001)
pub trait Handler {
    /// Write the complete reply into `out` (cleared, capacity reused) and return
    /// `Reply`, or return `Drop` to stay silent. The reply's ID is the handler's job.
    async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome;
}

pub struct Server<H> { /* Rc<H>, options, Rc<stats>, in-flight counter, (M1.21) acl */ }
impl<H: Handler + 'static> Server<H> {
    pub fn new(handler: H, options: ServerOptions) -> Self;
    pub fn bind_udp(&self, addr: SocketAddr) -> io::Result<UdpListener<H>>;
    pub fn bind_tcp(&self, addr: SocketAddr) -> io::Result<TcpListener<H>>; // M1.18
    pub fn stats(&self) -> StatsSnapshot;
}
impl<H: Handler + 'static> UdpListener<H> {    // TcpListener<H>: same two methods
    pub fn local_addr(&self) -> SocketAddr;
    pub async fn run(self);                     // serves until the future is dropped
}

#[derive(Clone, Debug)]
pub struct ServerOptions {
    pub udp_in_flight: usize,             // default 512, shared by all UDP listeners
    pub tcp_connections: usize,           // default 64, shared by all TCP listeners
    pub tcp_idle_timeout: Duration,       // default 10 s
    pub max_udp_payload: u16,             // default 1232, valid 512..=4096 (M1.16)
    pub recv_buffer_size: Option<usize>,  // SO_RCVBUF; None = OS default
    pub send_buffer_size: Option<usize>,  // SO_SNDBUF; None = OS default
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsSnapshot { /* u64 counters, §9; each task adds the ones it needs */ }
```

**Decided: the server parses, once.** It needs the parse anyway: drop rules, FORMERR,
REFUSED with the question echoed (M1.21), the client's EDNS size for truncation (M1.16).
The handler gets a valid `QueryView` and never re-parses. Malformed input never reaches
the handler. Opcode, QCLASS and RD semantics stay the handler's (SPEC-dns-wire §3).

**Decided: `Protocol`, not `Transport`.** `upstream::Transport` is a trait for how
upstream bytes travel; the server's field only says how *this* query arrived. It carries
no size: the server owns truncation, so the handler always writes the full reply.

`bind_*` returns `io::Error` from the OS; there is no crate error enum in M1. `run`
handles per-packet and per-connection errors internally (count, log, continue).
Dropping `run` stops accepting; spawned tasks end with the runtime. Graceful drain
(≤ 2 s, ARCHITECTURE §8) is M5.

## 4. Message rules (both protocols)

Applied in this order to every UDP datagram and every TCP frame:

| # | Condition | UDP | TCP | Since |
|---|---|---|---|---|
| 1 | length < 12 or > 4,096 (`MAX_QUERY_LEN`) | drop | close | M1.9 / M1.18 |
| 2 | QR = 1 (it's a response: reflection-loop guard) | drop | close | M1.9 / M1.18 |
| 3 | ACL denies the client (§8) | REFUSED if it parses, else drop | same, then close | M1.21 |
| 4 | rate limit exceeded | M4 (A7) | M4 | M4 |
| 5 | `QueryView::parse` fails | FORMERR via `write_formerr` (drop if it returns false) | FORMERR, keep open | M1.9 |
| 6 | EDNS version > 0 | BADVERS (RFC 6891 §6.1.3) | same | M1.16 |
| 7 | otherwise | `Handler::handle` | same | M1.9 |

- **Why FORMERR, not drop (rule 5):** RFC 1035 §4.1.1 defines it, it tells a broken
  client to stop retrying, and it can't amplify: it echoes at most the query's own header
  and question (plus a minimal OPT only if the query had one). A query with an
  unrecognized opcode *and* no parseable question gets FORMERR, not NOTIMP; acceptable,
  since we implement neither.
- **Why 4,096 (rule 1):** real queries are under ~600 bytes even with EDNS padding
  (RFC 8467). The cap bounds per-task copies and per-connection buffers. Not configurable.
- **Rule 6 lives here** because it is a responder-level EDNS rule that every handler
  (forwarder now, pipeline in M2) would otherwise repeat. This refines SPEC-dns-wire §4,
  which said "the daemon" returns BADVERS.
- **After the handler:** `Drop` → nothing is sent. `Reply` with < 12 bytes → dropped and
  counted (handler bug, never sent). TCP reply > 65,535 bytes → SERVFAIL instead
  (`write_error_response`). UDP reply over the limit → truncated (§5).

## 5. UDP (M1.9, M1.16)

**Socket (M1.9):** socket2, non-blocking, then `tokio::net::UdpSocket::from_std`.
IPv6 sockets set `IPV6_V6ONLY` so `0.0.0.0` and `[::]` can both be bound and no
v4-mapped client addresses appear. Optional `SO_RCVBUF`/`SO_SNDBUF`. No `SO_REUSEPORT`
(that is the scale-out path, ADR-001).

**Receive loop:** one reusable receive buffer of `MAX_QUERY_LEN + 1` bytes per listener;
a datagram that fills it was larger than the cap (the kernel truncated it), so rule 1
drops it. Rules 1–6 run inline in the loop, with no task: server-generated replies are
sent with `try_send_to` and dropped if the socket buffer is full, so a garbage flood
costs no allocation and never blocks receiving. A query that passes gets copied into
its own `Vec`, and is handled in one `spawn_local` task that calls the handler and sends
with `send_to`. The task re-derives its `QueryView` from the copy, because a view can't
outlive the shared receive buffer. Same bytes, so it can't fail differently (an `Err`
there is still handled, as a drop); it costs one more header + question read. A guard decrements the in-flight counter on
completion *or* cancellation. At the cap (`udp_in_flight`) the datagram is dropped and
`udp_overload` is counted: a client retries, and memory stays bounded
(512 × ≲ 8 KiB per task ≈ 4 MiB worst case).

Receive/send errors are counted and logged; the loop continues. Unconnected UDP sockets
don't report ICMP errors, so one bad client can't stop the listener.

**Allocation note:** M1 allocates per handled datagram (task, packet copy, `out`). The
zero-allocation target (SPEC §7.1) is measured on the pipeline in M3. If the server
dominates, M3 adds buffer reuse or a poll-once-inline fast path, with numbers.

**Payload limit and truncation (M1.16, RFC 1035 §4.2.1, RFC 6891 §6.2.3–6.2.5):**
limit = 512 without OPT, else the client's advertised size clamped to
`[512, max_udp_payload]`. 1232 is DNS Flag Day 2020's IP-fragmentation-safe size and
matches the OPT size dns-wire writes (SPEC-dns-wire §5). A larger reply is replaced by
`write_truncated(&req.query, out)`: header + question (+ OPT if the client sent one),
TC=1, RCODE 0, all other counts 0. The client retries over TCP. Until M1.16, replies are
sent as written.

New dns-wire function at M1.16 (added to SPEC-dns-wire §5 with this spec):
```rust
/// Same as `write_error_response(q, Rcode::NoError, out)` plus TC=1.
pub fn write_truncated(q: &QueryView<'_>, out: &mut Vec<u8>);
```

## 6. TCP (M1.18, RFC 7766)

**Socket:** socket2 with `SO_REUSEADDR` (restart without waiting out `TIME_WAIT`),
`IPV6_V6ONLY` on v6, `TCP_NODELAY` on accepted streams.

**Accept loop:** one `spawn_local` task per connection. At `tcp_connections` the new
connection is closed at once and `tcp_rejected` counted. An accept error (e.g. `EMFILE`)
is counted and followed by a 100 ms pause, so fd exhaustion doesn't spin the thread.

**Connection task (M2.1: pipelined, RFC 7766 §6.2.1.1):** reads 2-byte big-endian length
prefixes and their messages (RFC 7766 §8) into one fixed reassembly buffer of
`2 + MAX_QUERY_LEN` bytes, applies §4 to each complete frame, and runs every query that
reaches the handler as its own local task (a `JoinSet`, no new crate). Up to
`tcp_queries_per_connection` queries (default 16) run at once; at the cap the task stops
reading until one finishes (backpressure: unread input stays in the kernel's socket
buffer, and the reassembly buffer never holds more than one frame). Replies are written
**as they finish, possibly out of order** (RFC 7766 §6.2.1.1 MAY; clients match by ID),
by the connection task alone: prefix + reply in one `write_all` from a reused buffer, one
write at a time, so frames are never interleaved and leave in one segment (§8). Replies
are never truncated. Server-generated replies (FORMERR, BADVERS, REFUSED) are written
inline, without a task. A handler `Drop` sends nothing for that query and keeps the
connection open.

**Timeouts (RFC 7766 §6.2.3):** `tcp_idle_timeout` (10 s) runs only while **no query is
in flight**: from the last completed frame or reply to the last byte of the next query.
That one deadline covers idle clients and slow-loris partial frames; a slow upstream
can't make it fire. Writing a reply has the same deadline (a client that stops reading).
Expiry closes the connection (`tcp_idle_closed`).

**Closing:** EOF from the client (also inside a partial frame, which is discarded)
stops reading; queries in flight finish and their replies go out, then the connection
closes. A read error, a write error, a write timeout or a §4 close rule (bad length,
QR=1) closes at once and cancels every query still in flight on that connection (the
`JoinSet` aborts them on drop). The global `tcp_connections` cap is unchanged, so total
TCP work is bounded by `tcp_connections × tcp_queries_per_connection` (64 × 16).

## 7. Arrival address (M1.20, ⚠ risk)

On a host with several addresses, a reply to a wildcard-bound socket must leave from the
address the query arrived on, or the client drops it. UDP sockets enable `IP_PKTINFO`
(v4) / `IPV6_RECVPKTINFO` (v6). Receive with nix `recvmsg`, read the destination from the
control message into `Request.local`, and reply with `sendmsg` + the matching pktinfo
control message. Both run inside tokio's readiness API (`UdpSocket::async_io` /
`try_io`), so the thread never blocks. nix 0.32 exposes these on Linux and Apple
targets; no `unsafe` and no new dependency (`libc` types via `nix::libc`). The same path
runs for specific-address sockets too, so there is one code path.

**Fallback,** if macOS can't do it: the daemon binds one socket per interface address
instead of a wildcard. That is documented in this spec before code changes. TCP needs
none of this: an accepted stream's local address is the arrival address.

**As built (M1.20):** the primary path works on both OSes; no fallback was needed. The
reply's v4 pktinfo sets `ipi_spec_dst` to the received destination and `ipi_ifindex` 0
(routing picks the interface; macOS ignores the source otherwise); v6 echoes address and
interface (link-local needs it). A multicast/broadcast destination, or a missing control
message, leaves the source to the kernel.

## 8. Client ACL (M1.21, ADR-007)

```rust
pub struct IpNet { /* addr: IpAddr, prefix_len: u8; FromStr "192.168.1.0/24" */ }
pub trait InterfaceSource { fn subnets(&self) -> io::Result<Vec<IpNet>>; }
pub struct SystemInterfaces; // getifaddrs (nix::ifaddrs)
pub struct ClientAcl { /* loopback + interface subnets + extra; last refresh */ }
impl ClientAcl {
    pub fn new(extra: Vec<IpNet>, source: Box<dyn InterfaceSource>) -> io::Result<Self>;
    pub fn allows(&self, client: IpAddr) -> bool; // may refresh lazily, see below
}
```

Allowed: loopback (`127.0.0.0/8`, `::1`), any subnet of a host interface address (v4
and v6, including link-local), and `extra_networks`. Netmask → prefix length by counting
leading one bits; a non-contiguous mask skips that address (logged); a missing mask
means a host prefix (/32, /128). The check is a linear scan over a handful of prefixes.
On a miss, re-read the interfaces if the last read was ≥ 10 s ago (`tokio::time::Instant`,
so tests use `tokio::time::pause`), then decide. `getifaddrs` is a fast syscall, not
blocking I/O, so it runs on the runtime thread. The ACL is also read at startup, but not on
SIGHUP (SPEC-daemon §13.4). Interior state is `RefCell`, never borrowed across `.await`.
A `Box<dyn>` is fine here: it's called at most once per 10 s, never per query.

Denied clients: rule 3 in §4, the handler is never called, counted as `refused`.
On TCP, the client's address is fixed per connection, so it is checked once at accept;
a denied connection gets REFUSED for its first parseable query and is closed.

## 9. Defaults and counters

| Setting | Default | Why |
|---|---|---|
| `udp_in_flight` | 512 | Home LAN (≤ 50 devices). dnsmasq's comparable limit is 150. ~4 MiB worst case |
| `tcp_connections` | 64 | Few clients use TCP; bounds fds and buffers |
| `tcp_idle_timeout` | 10 s | RFC 7766 §6.2.3 wants seconds, not minutes, under load |
| `tcp_queries_per_connection` | 16 | M2.1: pipelining without one client monopolizing the thread. `ServerOptions` only, not in `fenrir.toml` (0 is treated as 1) |
| `max_udp_payload` | 1232 | DNS Flag Day 2020; avoids IP fragmentation |
| `MAX_QUERY_LEN` | 4096 (const) | §4 rule 1 |
| socket buffers | OS default | Tune only with measurements |

`StatsSnapshot` counters: `udp_received`, `tcp_accepted`, `short_or_oversize`,
`response_dropped`, `formerr`, `refused`, `badvers`, `truncated`, `udp_overload`,
`tcp_rejected`, `tcp_idle_closed`, `bad_handler_reply`, `io_errors`. They are `Cell<u64>`
behind an `Rc` on the runtime thread. The M5 API asks for a snapshot by message
(ADR-001: API state must be `Send`).

## 10. `testkit` (M1.9, dev-only crate)

`fenrir-testkit` (`publish = false`, used only as a dev-dependency) builds test packets
with hickory-proto:
```rust
pub struct QueryBuilder { /* id, name, qtype, rd, cd, edns: Option<(u16 size, bool do)> */ }
impl QueryBuilder {
    pub fn new(name: &str, qtype: u16) -> Self; // id 0x1234, RD=1, no EDNS
    pub fn id(self, id: u16) -> Self; pub fn cd(self, cd: bool) -> Self;
    pub fn edns(self, size: u16, dnssec_ok: bool) -> Self; // used from M1.15
    pub fn build(self) -> Vec<u8>;
}
pub fn query_bytes(name: &str, qtype: u16) -> Vec<u8>; // QueryBuilder::new(..).build()
```
`FakeUpstream` joins it in M1.11 (SPEC-upstream). Test helpers may `unwrap`.

## 11. Verification

All tests are hermetic and loopback-only. IPv6 tests skip with a message if `::1`
can't be bound. Timeouts use `tokio::time::pause` where the code allows it.

- **M1.9 `tests/udp.rs`:** reply carries the query ID (v4, v6); a slow handler doesn't
  delay a second query; < 12 bytes, > 4096 bytes and QR=1 are dropped without calling the
  handler; garbage after a valid header gets FORMERR; `Outcome::Drop` sends nothing;
  a < 12-byte handler reply is not sent; in-flight cap: with cap 1 and a blocked handler,
  the second datagram is dropped and `udp_overload` = 1; a cancelled task frees its slot.
- **M1.16:** 600-byte reply → TC to a non-EDNS client, full to an EDNS-1232 client;
  client size 4000 is clamped to 1232; size 100 is raised to 512; truncated reply
  decodes with hickory, has TC=1 and echoes OPT only when sent; version 1 → BADVERS.
- **M2.1 `tests/tcp.rs`:** a slow first and a fast second query → the second reply comes
  first; with cap N, query N+1 isn't started until one finishes; 50 pipelined queries →
  50 whole matching replies; 3 queries + half-close → 3 replies; a slow query outlives
  the idle timeout.
- **M1.18 `tests/tcp.rs`:** two queries on one connection both answered; idle
  close; partial frame times out; cap enforced; length < 12 and > 4096 close; QR=1
  closes; FORMERR keeps the connection open; a 2,000-byte reply arrives untruncated.
- **M1.20 `tests/pktinfo.rs`:** wildcard socket, query to `127.0.0.1` / `::1` → reply
  source matches (both OSes); Linux only: query to `127.0.0.2` → reply from `127.0.0.2`.
- **M1.21:** unit `acl`: prefix math v4/v6, non-contiguous mask, missing mask, refresh
  at most once per 10 s with a counting fake source. `tests/acl.rs`: an ACL without
  loopback refuses a `127.0.0.1` client over UDP and TCP, handler never called, reply
  size ≤ query size; a malformed query from a denied client gets nothing.

## 11a. As built (M1)

Additions to the interfaces above, made while implementing (`decision-log.md`):
- `Server::with_acl(handler, options, acl)`; `Server::new` uses `ClientAcl::system()`
  (loopback + host subnets; loopback only if `getifaddrs` fails).
- `ClientAcl::system()`, `ClientAcl::deny_loopback()` (tests: refuse a loopback client),
  `IpNet::new` / `IpNet::contains`, `InvalidIpNet` (the `FromStr` error).
- `TcpListener<H>` has the same `local_addr()` / `run()` as `UdpListener<H>`.
- M1.18 found that sequential TCP processing (decision 5) gives pipelining clients
  head-of-line blocking: `dnsperf -m tcp` averaged 2.9 s per query against Quad9
  (`bench/results/2026-12-17-M1.md`). Stub resolvers are unaffected. Up for review.

## 12. Decisions (approved)

1. **Server parses once**, `Request.query: QueryView` (§3). Malformed input never
   reaches the handler.
2. **`Request.protocol: Protocol { Udp, Tcp }`**, no size inside (§3).
3. **Drop vs FORMERR** as in the §4 table. BADVERS in the server (refines SPEC-dns-wire §4).
4. **Defaults** as in §9, plus the 4,096-byte query cap.
5. ~~**TCP is sequential** per connection in M1 (§6), a documented SHOULD deviation.~~
   **Superseded in M2.1** (decision-log #33): pipelined queries run concurrently, up to
   `tcp_queries_per_connection`, and replies go out as they finish (§6).
6. **New dns-wire function `write_truncated`** at M1.16 (§5).
7. **`LocalRuntime` instead of `current_thread` + `LocalSet`** (ADR-001), and the
   axum finding there.
