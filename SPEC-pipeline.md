# Module spec: pipeline (M2 scope)

> **Status: approved under Felix's blanket approval for the autonomous M2 run (M2.12);
> review with `decision-log.md`.** Package `fenrir-pipeline`, `crates/pipeline`.
> Implements SPEC §6 (`pipeline` row), ARCHITECTURE §4; ADR-001, ADR-005. Replaces the
> daemon's M1 `ForwardHandler` (SPEC-daemon §5, §6). Signatures below are contracts, not
> code to add ahead of its task.

## 1. Scope and invariants

The pipeline is the hot path behind the DNS server: for each well-formed query it
decides (policy), then either answers locally (blocked) or asks the resolver.

| Task | Adds |
|---|---|
| M2.13 | crate, `Pipeline<R, S>` implementing `dns_server::Handler`, the behavior table (§3), `QueryEvent`, `QueryEventSink`, `NoopSink` |
| M3 | the cache path (hit = memcpy + patch), the zero-allocation test |
| M4 | local records, CNAME inspection, conditional-forwarding routes; `QueryEventSink` moves to `query-log` |

Invariants: single-threaded (ADR-001), generic over `R: Resolve` (ADR-005, no `dyn`).
The policy snapshot is loaded **once per query** (`ArcSwap::load`) and dropped before any
`.await`, so a swap never waits for a slow upstream and a query sees one consistent
snapshot. The blocked path makes no allocation besides what `out` already holds, and never
calls the resolver. Per-query logs are `trace!`.

**Dependency (capability-map change):** the pipeline implements `dns_server::Handler`
(plan §10.3, M2.12), so `fenrir-pipeline` depends on `fenrir-dns-server` for the trait
and `Request`. dns-server depends only on dns-wire, so this adds no cycle. SPEC §6 is
updated with this task.

## 2. Interface

```rust
pub struct Pipeline<R, S = NoopSink> { /* resolver, policy, sink, payload_size */ }
impl<R: Resolve, S: QueryEventSink> Pipeline<R, S> {
    /// `payload_size`: the UDP size our OPTs advertise (`server.max_udp_payload`).
    pub fn new(resolver: R, policy: Arc<ArcSwap<PolicySnapshot>>, sink: S, payload_size: u16) -> Self;
}
impl<R: Resolve, S: QueryEventSink> Handler for Pipeline<R, S> { /* §3 */ }

/// One per query, after the reply is written (Q8). M2 fills what it knows without
/// interning; M4's query-log interns names and clients.
#[derive(Clone, Copy, Debug)]
pub struct QueryEvent<'a> {
    pub client: IpAddr,
    pub qname: &'a NameBuf,
    pub qtype: u16,
    pub protocol: Protocol,
    pub status: Status,
    pub rcode: u8,                 // the reply's RCODE (low 4 bits)
    pub upstream: Option<u8>,      // forwarded: which upstream answered
    pub duration: Duration,        // from handler entry to reply written
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Forwarded(ForwardReason),      // policy said forward and the resolver answered
    Blocked(BlockReason),
    NotImplemented,                // opcode ≠ QUERY
    Refused,                       // signed query, AXFR/IXFR
    ServFail,                      // resolve failed or the reply couldn't be adjusted
}
pub trait QueryEventSink { fn record(&self, event: &QueryEvent<'_>); }
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopSink;               // M2: records nothing
```

`record` must not block or allocate on the hot path (M4's implementation does a
`try_send` of a fixed-size event, SPEC §7.1.3). Events borrow the name, so the no-op sink
costs nothing.

## 3. Per-query flow and behavior table

The server has already applied its rules (SPEC-dns-server §4: size, QR=1, ACL, FORMERR,
BADVERS). In order:

| # | Condition | Reply | Status |
|---|---|---|---|
| 1 | opcode ≠ QUERY (0) | NOTIMP | `NotImplemented` |
| 2 | TSIG/SIG(0)-signed (`is_signed`), or QTYPE AXFR (252) / IXFR (251) | REFUSED | `Refused` |
| 3 | `decide(client, qname, qtype)` = `Block(reason)` | `write_blocked` with `blocked_answer(reason, qtype, req.local)`, the snapshot's TTL, our payload size and `ede_for(reason)` | `Blocked(reason)` |
| 4 | `Forward(_)` and `resolve` fails | SERVFAIL | `ServFail` |
| 5 | `Forward(_)` and the reply can't be adjusted (EDNS fix-up, ID, question case) | SERVFAIL | `ServFail` |
| 6 | `Forward(reason)` | the upstream reply, adjusted (§4) | `Forwarded(reason)` |

Rows 1, 2, 4, 5 and 6 are SPEC-daemon §5's M1 table, unchanged; that section now points
here. Rows 1–2 run before policy: an unsupported query is refused whatever its name.
Error replies use `write_error_response`; if that fails (only BADVERS can) the query is
dropped. The route is `RouteId::DEFAULT` until M4.

## 3a. Cache path (M3.5, SPEC-cache)

Row 6 of §3 becomes three rows. Rows 1–5 are unchanged; blocked queries (row 3) never touch
the cache, so policy is always applied first and a snapshot that newly blocks a cached name
blocks it on the next query.

| # | Condition | Reply | Status |
|---|---|---|---|
| 6a | `Forward(reason)`, `cache.get(key)` hits | the stored reply, aged, then adjusted (§4) | `Cached(reason)` |
| 6b | `Forward(reason)`, miss, `resolve` succeeds | `cache.insert(key, reply)` (the raw reply, before §4), then adjusted | `Forwarded(reason)` |
| 6c | a hit can't be adjusted | SERVFAIL (as row 5) | `ServFail` |

```rust
impl<R, S> Pipeline<R, S> {
    /// Uses `cache` for forwarded queries. Without it, every forwarded query is resolved.
    pub fn with_cache(self, cache: Cache) -> Self;
}
pub enum Status { …, Cached(ForwardReason) }   // answered from the cache
```

- The cache is a `RefCell<Cache>` in the pipeline (ADR-001); each borrow ends before the
  next `.await`. `now` is `tokio::time::Instant::now().into_std()`, so a paused test clock
  ages entries; this adds `tokio` (workspace features) as a pipeline dependency.
- The raw reply is stored, OPT and all, so a later client with or without EDNS gets its own
  OPT treatment from §4. `insert`'s `Skip` is logged at `trace!`.
- A cached event's `upstream` is `None`.

**As built (M3.5):** a pipeline built without `with_cache` holds a capacity-0 cache (every
lookup a miss, nothing stored), so `new` kept its M2 signature. `cache_stats()` exposes the
counters (tests; M5 stats).

## 4. EDNS fix-up of forwarded replies (from SPEC-daemon §6)

The resolver always asks with an OPT, so its reply usually has one:
- client sent no OPT → `strip_opt(out)` (RFC 6891 §7);
- client sent an OPT → `set_opt_payload(out, payload_size)`; no OPT in the reply is fine;
- then `patch_id(out, client_id)` and `restore_question_case(out, query)`.

Any failure → SERVFAIL (row 5). Blocked replies need none of this: `write_blocked`
already writes the client's ID, question and OPT.

## 5. Tests (M2.13)

With a fake `Resolve` that counts calls and a recording sink:
- a blocked query → 0 resolver calls, the right reply (per mode), `Blocked(reason)` event;
- an allowed or unlisted query is forwarded unchanged (ID, case, OPT rules of §4);
- `IP` mode answers with `Request.local`;
- the M1 behavior table still holds (the `ForwardHandler` tests move here);
- a snapshot swapped between two queries applies to the second;
- every query emits exactly one event, with the status of §3.

The daemon's M1 end-to-end tests (`crates/fenrir/tests/forward_*.rs`) pass unchanged.

## 5a. As built (M2.13)

- `Pipeline::resolver()` exposes the resolver (tests; M5 stats). An event's `rcode` is 0
  when the outcome is `Drop` (nothing sent).
- The daemon's type is `Pipeline<Resolver, NoopSink>`. The former `ForwardHandler` tests
  live in `crates/pipeline/tests/pipeline.rs` with their assertions unchanged.

## 6. Decisions (settles the pipeline rows of plan §10.5)

1. **`QueryEvent` in M2** borrows the name and carries client, qtype, protocol, status,
   rcode, upstream and duration; no timestamp (the M4 sink stamps it) and no interned ids.
2. **The EDNS fix-up of forwarded replies lives in the pipeline** (§4), with the rest of
   the former `ForwardHandler`.
3. **`QueryEventSink` is defined here in M2** and moves to `query-log` in M4 (query-log
   can't depend on pipeline: pipeline depends on query-log).
4. **The pipeline implements `Handler`**, so it depends on dns-server (§1).
5. Rows 1–2 (NOTIMP, REFUSED) run before policy (§3).

## M4 amendment (supersedes the proposed sink move above)

QueryEventSink remains here. Query-log depends on pipeline and implements the trait with
a preallocated local queue + Notify; pipeline never imports query-log. Local answers have
Status::Local and reachable target blocks Status::Cname(reason). Read grouped policy before
local/cache/resolution, pass selected RouteId to the resolver, bypass cache for conditional
routes, and re-inspect raw cached CNAME chains under the current client's policy.
Coalescing identity is (QueryKey, RouteId), including across policy swaps.

Production uses Daemon::bind_managed with the real sink. Daemon::bind/build_policy remain
explicit hermetic/legacy embedding helpers; they do not initialize production persistence.
Local A/AAAA/PTR/CNAME synthesis writes caller buffers without heap allocation. CNAME
inspection walks at most 16 relevant targets in fixed stack storage, not a heap sidecar.
