# Module spec: upstream

> **Approved by Felix (M1.10),** including every decision in §11.
> Package `fenrir-upstream`, `crates/upstream`. Implements SPEC §6, §10; ADR-001, ADR-005, ADR-008.
> Signatures below are contracts, not code to add ahead of its task.

## 1. Scope and invariants

Upstream gets an answer for a `QueryKey` from another DNS server, and only accepts an
answer that is provably the reply to the query it sent.

| Task | Adds |
|---|---|
| M1.11 | `Transport` trait, `UdpTransport`, `UpstreamError`; `testkit::FakeUpstream` (UDP) |
| M1.12 | `Resolve` trait, `RouteId`, `ResolveMeta`, `ResolveError`, `Forwarder` (one upstream); dns-wire `write_query` |
| M1.17 | OPT on upstream queries (§4); dns-wire `set_opt_payload` for the daemon |
| M1.19 | `TcpTransport`, `Do53Transport` (UDP, then TCP on TC=1); FakeUpstream TCP mode |
| M1.22 | Several upstreams, adaptive timeouts, health, selection |
| M1.23 | `Coalescing<R: Resolve>` decorator |

Invariants: single-threaded (ADR-001), no locks, no `Send` bounds. Every wait has a deadline
(`tokio::time::Instant`, so tests use `tokio::time::pause`). Nothing is unbounded: sockets in
use, coalesced keys, response sizes. Network input never panics; `clippy::indexing_slicing`
is denied here too. No live network access in default tests.

## 2. Interface

```rust
/// How bytes travel to one server (UDP, TCP, DoH in M7). One value per server address;
/// cheap to create, so the recursor (M8) can make one per authoritative server.
#[allow(async_fn_in_trait)] // ADR-001
pub trait Transport {
    /// Sends `query` (its ID is overwritten with a fresh random one) and writes the matching
    /// response, verbatim, into `resp` (cleared first). Gives up at `deadline`.
    async fn exchange(&self, query: &mut [u8], key: &QueryKey, deadline: Instant,
                      resp: &mut Vec<u8>) -> Result<(), UpstreamError>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UpstreamError {
    Timeout,              // deadline passed without a matching response
    Io(io::ErrorKind),    // e.g. ConnectionRefused from ICMP port unreachable
    Malformed,            // TCP only: frame < 12 bytes, or a non-matching response (M1.19)
}

/// How an answer is obtained: Forwarder now, Recursor (M8), Validating<R> (M9).
#[allow(async_fn_in_trait)] // ADR-001
pub trait Resolve {
    /// Writes a complete DNS response for `key` into `out` (cleared first). Its ID is
    /// arbitrary: the caller patches the client's ID and question case.
    async fn resolve(&self, key: &QueryKey, route: RouteId, out: &mut Vec<u8>)
        -> Result<ResolveMeta, ResolveError>;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RouteId(pub u16);
impl RouteId { pub const DEFAULT: RouteId = RouteId(0); } // only route in M1; M4 adds more
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolveMeta { pub upstream: u8 /* index in config order */, pub rtt: Duration }
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    Timeout,    // total deadline passed
    AllFailed,  // every attempt failed before the deadline
    Overloaded, // `max_outstanding` reached; nothing was sent
}

pub struct UdpTransport { /* server: SocketAddr */ }
impl UdpTransport { pub fn new(server: SocketAddr) -> Self; }
pub struct Forwarder<T> { /* upstreams: Vec<T>, health, options, outstanding count */ }
impl<T: Transport> Forwarder<T> {
    pub fn new(upstreams: Vec<T>, options: ForwarderOptions) -> Self; // 1..=255 upstreams
}
impl<T: Transport> Resolve for Forwarder<T> { /* §5 */ }
#[derive(Clone, Debug)]
pub struct ForwarderOptions {
    pub attempt_timeout: Duration, // 1 s; from M1.22 the initial value of the adaptive timeout
    pub total_deadline: Duration,  // 4 s
    pub max_outstanding: usize,    // 256 upstream sockets in use at once
}
```

**Decided: the upstream query is built from the `QueryKey`,** not copied from the client.
Coalescing needs it (one upstream query serves many clients), it strips client-chosen bytes
(ID, flags, options) from what we send, and it gives the cache one canonical form.
New dns-wire function (M1.12, added to SPEC-dns-wire §5):
```rust
/// Header (ID 0, opcode QUERY, RD=1, CD from key, other flags 0, QDCOUNT=1) + question
/// (lowercased name, qtype, qclass). From M1.17 also one OPT (§4), ARCOUNT=1.
pub fn write_query(key: &QueryKey, out: &mut Vec<u8>);
```
The name is written uncompressed from `NameBuf`'s dotted form; that is lossless because
`NameBuf` rejects `.` inside labels (SPEC-dns-wire §2). The root name is one zero byte.

**Decided: the transport sets the ID.** ID, source port and matching are one defense, and
each attempt (including retries) needs a fresh ID. So the forwarder builds the query once
with ID 0 and the transport overwrites bytes 0–1 per attempt.

## 3. Security (RFC 5452)

An off-path attacker who can guess a pending query's ID, port and question can inject a
forged answer (the Kaminsky attack). Every defense below raises the number of guesses.

- **ID:** 16 bits from `rand::rng()` (rand 0.10: ChaCha12, seeded and reseeded from the OS),
  fresh per attempt. Never a counter (§11 "Never").
- **Source port:** **a new UDP socket per attempt, bound to port 0**, so the OS picks a
  random ephemeral port. Linux and macOS both randomize this (Linux range 32768–60999 ≈
  15 bits, so ≈ 31 bits with the ID, RFC 5452 §10). The alternative, picking our own port
  from 1024–65535 and retrying on `EADDRINUSE`, gains ~1 bit but can briefly occupy a port a
  local service is about to bind (mDNS, DHCP). Not chosen.
- **Peer:** the socket is `connect()`ed to the upstream, so the kernel drops datagrams from
  any other address or port (RFC 5452 §9.1).
- **Matching:** `response_matches(reply, id, key)`: QR=1, opcode QUERY, same ID, one question
  equal to the key's name (ignoring case), type and class. Anything else is ignored and the
  attempt keeps waiting until its deadline; each ignored datagram is counted (`mismatched`).
- **Size:** UDP replies are received into a buffer of 4,097 bytes; anything longer than
  4,096 (we never advertise more than 1232) is ignored like a mismatch, so a kernel-truncated
  datagram is never passed on.
- **One query per key in flight** (M1.23) also defeats the birthday attack (RFC 5452 §5):
  many identical client queries never become many upstream queries an attacker can race.
- We never set AD in queries; AD in a reply is passed through from the upstream (as Pi-hole
  does). It means "validated" only once we validate ourselves (M9).

## 4. EDNS policy (M1.17)

- **Upstream queries always carry one OPT:** UDP payload 1232 (DNS Flag Day 2020, the same
  value the server uses), version 0, DO from the key, CD in the header from the key, no
  options. Until M1.17, `write_query` sends no OPT and upstreams cap UDP replies at 512.
- **The reply goes back as received;** per-client adjustments are the daemon's job (SPEC-daemon),
  because coalesced clients share one reply:
  - client sent no OPT → `strip_opt` (RFC 6891 §7: no OPT to a non-EDNS client);
  - client sent an OPT → the reply's OPT keeps upstream's flags, extended RCODE and options
    (e.g. Extended DNS Errors, RFC 8914), but its payload size is set to ours (1232) with
    new dns-wire `set_opt_payload(packet: &mut [u8], size: u16) -> Result<bool, ParseError>`
    (validates like `strip_opt`; `false` = no OPT). The field advertises *our* capacity,
    not Quad9's (RFC 6891 §6.2.3).

## 5. Forwarder (M1.12, M1.22)

`resolve`:
1. If `max_outstanding` sockets are in use → `Overloaded` at once (bounds file descriptors;
   the server's caps make this rare).
2. `write_query(key, buf)` once. `route` is ignored until M4 (conditional forwarding).
3. Attempts until `total_deadline`: pick an upstream (§6), `exchange` with
   `deadline = min(now + attempt_timeout, total_deadline)`. Each attempt gets a new socket,
   ID and port; an earlier attempt's socket is closed, so a late answer to it is dropped.
   An upstream that failed fast (I/O error, or an RCODE from step 4) is not tried again in
   this query, so a refusing server can't cause a tight retry loop; one that timed out may be.
   Racing old attempts would save work on slow upstreams but needs more machinery; we add it
   only if measurements ask for it.
4. A response with RCODE REFUSED, NOTIMP or FORMERR counts as that upstream failing: try the
   next one. Every other RCODE (including SERVFAIL, which a validating upstream returns for
   bogus DNSSEC, and NXDOMAIN) is the answer.
5. On success write the response into `out`, return `ResolveMeta`. If the deadline passed →
   `Timeout`; if no upstream is left to try (all failed fast) → `AllFailed`. The daemon turns both into SERVFAIL.

**Defaults:** attempt timeout 1 s, total deadline 4 s (common stubs give up at 5 s, so
SERVFAIL arrives before they retry), `max_outstanding` 256. With one upstream that is up to 4
attempts, each with a new ID and port.

## 6. Health and selection (M1.22)

Per upstream, on the runtime thread: smoothed RTT and RTT variance (RFC 6298 style,
α = 1/8, β = 1/4, from successful attempts), consecutive failures, and `retry_at`.
- **Timeout per attempt:** `clamp(srtt + 4·rttvar, 200 ms, 1500 ms)`; `attempt_timeout`
  until the first sample. *(M1.22)* Doubled per consecutive failure, at most 1500 ms
  (RFC 6298 §5.5): without it, an upstream whose RTT rose above its timeout could never
  produce the success that updates srtt. A timeout cut short by the total deadline is not
  counted as a failure.
- **Unhealthy** after 3 consecutive failures (timeout, I/O error, REFUSED/NOTIMP/FORMERR):
  skipped until `retry_at = now + backoff`, backoff 5 s doubling to 60 s. After that, one
  real query may try it; success resets it, failure doubles the backoff.
- **Selection:** among healthy upstreams not yet tried in this query, choose randomly among
  those whose srtt is within 50 ms of the best (unknown srtt counts as best). This spreads
  load across Quad9's addresses and keeps every srtt fresh. If none is healthy, use the
  one whose `retry_at` is soonest: never refuse to try.
- No timers: health changes only when a query runs (SPEC §7.1.5).

## 7. TCP and fallback (M1.19, RFC 7766)

`TcpTransport::new(server)`: connect (bounded by the deadline), write the 2-byte length and
query in one write, read the 2-byte length and exactly that many bytes (≤ 65,535). Frame
< 12 bytes, or a response that doesn't match → `Malformed` (on TCP a mismatch is a broken
server, not a spoof, so we don't keep waiting). One query per connection in M1; reuse comes
with DoH (M7). `Do53Transport { udp, tcp }` implements `Transport`: UDP first, and if the
matching reply has TC=1, the same query over TCP to the same server with the remaining
deadline. This refines todo M1.19 ("`Forwarder` retries over TCP"): the fallback lives in the
transport, so `Forwarder` stays generic and the DoH transport (which never truncate) need no
special case. The daemon's `enum UpstreamTransport` (ADR-005) starts with `Do53`.

## 8. Coalescing (M1.23, ADR-008)

**Decided: a decorator,** `Coalescing<R: Resolve>`, implementing `Resolve`. The daemon wraps
its resolver enum once, outermost, so the recursor (M8) and the validator (M9) get it for free.

- Runtime-local map `QueryKey → Rc<Slot>` (no locks). The route isn't in the key: it depends
  only on the qname (ADR-008).
- The first query for a key spawns **one local task** that calls the inner `resolve` and
  stores `Result<(Rc<[u8]>, ResolveMeta), ResolveError>` in the slot, wakes every waiter
  (`tokio::sync::Notify`) and removes the map entry. Waiters, including the first caller,
  copy the shared bytes into their own `out`. Because the work lives in its own task, a
  cancelled waiter never cancels the query or strands the others; the entry is removed on
  success and error alike.
- **Bounds:** at most 1,024 keys and 256 waiters per key. Over either limit the query is
  resolved directly by the inner resolver, uncoalesced (still bounded by `max_outstanding`
  and the server's caps).

## 9. `testkit::FakeUpstream` (M1.11, TCP at M1.19)

A loopback DNS server in a local task. It records every query it receives (bytes + source
address) and answers by script, per qname, default `Answer`:

| Script | Behavior |
|---|---|
| `Answer` | Correct response: same ID and question, one A record `192.0.2.1`, TTL 300 |
| `Delay(d)` | `Answer` after `d` |
| `Silent` | Never answers |
| `WrongId` | First a reply with a different ID, then the correct one |
| `WrongQuestion` | First a reply for another name, then the correct one |
| `OtherPort` | First a reply from a second socket (wrong source port), then the correct one |
| `Oversize` | First a matching 5,000-byte reply, then the correct one |
| `Rcode(n)` | Response with RCODE `n`, no answers |
| `Truncate` | UDP: TC=1 with no answers; TCP: `Answer` with a 2,000-byte TXT record (M1.19) |
| `Close` / `ShortFrame` | TCP: close without answering / send a 4-byte frame (M1.19) |

## 10. Verification

All tests use FakeUpstream on loopback; timing tests use `tokio::time::pause`.
- **M1.11 `tests/udp.rs`:** `Answer` returns it; `WrongId`, `WrongQuestion`, `OtherPort` and
  `Oversize` each: the correct reply is accepted after the bad one; `Silent` → `Timeout` at
  the deadline; a closed port → `Io(ConnectionRefused)`; 8 exchanges use ≥ 2 distinct IDs
  and ≥ 2 distinct source ports (FakeUpstream's records).
- **M1.12 `tests/forwarder.rs`:** the bytes FakeUpstream received decode as lowercase name,
  RD=1, CD from key, no OPT; `Silent` → `Timeout` at the total deadline after 4 attempts;
  a closed port → `AllFailed` after exactly 1 attempt; `Rcode(REFUSED)` → `AllFailed`; `Rcode(SERVFAIL)`
  and `Rcode(NXDOMAIN)` are returned; `max_outstanding` = 1 with a `Delay` query → second is
  `Overloaded`. dns-wire unit tests: `write_query` output decodes with hickory, root name.
- **M1.17:** the upstream query has OPT 1232 with DO from the key; `set_opt_payload` unit tests
  (absent, present, malformed); end to end in the daemon (SPEC-daemon).
- **M1.19 `tests/tcp.rs`:** `Truncate` over UDP → the TCP answer is returned; `Silent` TCP →
  `Timeout`; `ShortFrame` / mismatch → `Malformed`; `Close` → error.
- **M1.22 `tests/failover.rs`:** `Silent` first upstream → second answers; after 3 failures an
  upstream is skipped until its backoff ends, then tried again; all `Silent` → `Timeout` no
  later than the total deadline; selection stays within the 50 ms band (seeded RNG for tests).
- **M1.23 `tests/coalesce.rs`:** 10 identical concurrent keys → FakeUpstream sees 1 query and
  all 10 get the answer; different CD → 2; different letter case → 1; an error reaches all
  waiters; a dropped waiter doesn't stop the others; the map is empty afterwards; the key
  limit makes the 1,025th key go uncoalesced.

## 10a. As built (M1)

Additions to §2, made while implementing (`decision-log.md`):
- `UdpTransport::server()`, `UdpTransport::mismatched()` (the §3 counter);
  `TcpTransport::new(server)`, `Do53Transport::new(server)`, `Do53Transport::udp()`.
- `Forwarder::upstreams()`, `Forwarder::with_seed(seed)` (reproducible selection in tests).
  `Forwarder::new` keeps `-> Self`: it uses the first 255 upstreams; with none, every query
  is `AllFailed` (the daemon's config check rejects both).
- `Coalescing::new(inner)`, `with_limits(max_keys, max_waiters)`, `inner()`, `in_flight()`.
- §6: the attempt timeout also doubles per consecutive failure (RFC 6298 §5.5).
- FakeUpstream serves TCP on its UDP port, records `Received { bytes, from, tcp }`, has
  `wait_for_queries(n)` (real-time wait, safe with a paused clock), and its forged replies
  answer `192.0.2.66`, so accepting one fails a test.

## 11. Decisions (approved)

1. Upstream query built from `QueryKey` via new dns-wire `write_query` (§2).
2. EDNS: always OPT 1232 upstream with DO/CD from the key; daemon strips OPT for non-EDNS
   clients and rewrites the payload size for EDNS clients via new `set_opt_payload` (§4).
3. Source port: OS-randomized ephemeral port, new socket per attempt (§3).
4. The transport sets the ID; defaults 1 s attempt / 4 s total / 256 outstanding (§5).
5. REFUSED/NOTIMP/FORMERR fail over; SERVFAIL and NXDOMAIN are answers (§5).
6. Health: RFC 6298-style RTO, unhealthy after 3 failures, 5→60 s backoff, random within a
   50 ms band (§6).
7. TC → TCP fallback inside `Do53Transport`, not in `Forwarder` (§7, refines todo M1.19).
8. Coalescing as a `Coalescing<R>` decorator with a task per key; limits 1,024 keys and
   256 waiters, overflow resolves uncoalesced (§8).
9. `Resolve::resolve` takes `&QueryKey` (ARCHITECTURE §7 sketched a `Question`).

## 12. M5 addition

`Forwarder::health()` returns each upstream's smoothed RTT and whether it's available now, for
`fenrir status`. Written for M5.1, approved by Felix.

## 13. M7 additions

- `UpstreamError::Tls(&'static str)`: the handshake failed, with the reason for humans (G7-5).
- `Forwarder::health()` also returns the last error of each upstream since its last answer, for
  `fenrir status`.
