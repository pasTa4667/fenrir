# ADR-001: One single-threaded runtime for all networking

- **Status:** Accepted — Felix approved M1.8
- **Date:** 2026-12-17
- **Milestone:** M1 (dns-server, upstream, daemon); applies to every later module

## Context

The reference device is a Pi Zero 2 W (4 × Cortex-A53, 512 MB, SPEC §2). It serves a home
network of ≤ 50 devices, a few hundred queries per second at peak. The targets are
< 30 MB RSS and < 100 µs p99 server-side processing (SPEC §12.2). The hot path keeps
mutable state: the response cache (M3), the in-flight coalescing map (M1.23), the ACL
subnet list (M1.21) and rate-limit buckets (M4).

| Option | Shared state | Cost |
|---|---|---|
| tokio multi-thread runtime | `Arc<Mutex>` / sharded locks, `Send + 'static` everywhere | Thread per core, lock and atomic traffic per query, `Send` bounds on every trait |
| **One current-thread runtime** for all networking | `Rc<RefCell>` / `Cell`, no locks | Uses one core for networking |
| N current-thread runtimes, one `SO_REUSEPORT` socket each | Shared-nothing, a cache per runtime | N copies of every cache. Not needed at home-LAN load |

One A53 core handles far more than a home network sends. Context switches, lock traffic
and per-thread stacks are pure overhead at this load.

## Decision

1. **All networking runs on one tokio `LocalRuntime`:** DNS listeners, upstream
   queries, the API (M5), DHCP (M6) and gravity downloads. `LocalRuntime` is the
   current-thread scheduler with `spawn_local` built in (stabilized in tokio 1.51; we
   pin 1.54). It replaces the earlier "`current_thread` runtime + `LocalSet`" plan: same
   scheduler, no extra `LocalSet` layer and no `run_until` wrapping. Tests use
   `#[tokio::test(flavor = "local")]`.
2. **Hot-path state is `Rc<RefCell<…>>` or `Cell`.** No `Mutex`, no atomics. No
   `.await` while a borrow is held (clippy `await_holding_refcell_ref` = deny).
3. **Traits on the hot path have no `Send` bounds:** `dns_server::Handler`,
   `upstream::Transport`, `upstream::Resolve` use native `async fn` (ADR-005). rustc's
   `async_fn_in_trait` lint warns about exactly this for public traits; each of them
   carries `#[allow(async_fn_in_trait)]` with a comment pointing here.
4. **Blocking or CPU-heavy work leaves the thread:**
   - `spawn_blocking`, at most 2 threads (`Builder::max_blocking_threads(2)`): gravity
     compile, API read queries.
   - One `std::thread` for the SQLite writer (M4).
   - Threads talk only through channels and `ArcSwap` (ARCHITECTURE §3.1).
5. **Scale-out path,** only if a benchmark demands it: N `LocalRuntime` threads, each
   with its own `SO_REUSEPORT` sockets and its own state. No code inside the hot path
   changes, because nothing in it is shared.

### Finding: axum (M5) fits on this thread

Checked in axum 0.8.9: handler futures must be `Send`, router state must be
`Clone + Send + Sync + 'static`, and `axum::serve` starts each connection with
`tokio::spawn`. On a `LocalRuntime`, `tokio::spawn` works and runs the task on the same
thread; `Send` is only checked, not used. So axum runs on the networking thread, with one
rule: **API state is `Send + Sync`** (`Arc<ArcSwap<PolicySnapshot>>`, tokio `mpsc`/`oneshot`
senders, the store's command channel). API handlers never touch `Rc` state directly. They
send a request message to its runtime-local owner (cache flush, server stats, query-log
ring) and await a `oneshot` reply. This matches ARCHITECTURE §3, so M5 needs no redesign.

## Consequences

- No locks or atomics per query, smaller memory footprint, deterministic tests on one
  thread (`tokio::time::pause` works everywhere).
- **A long synchronous computation stalls all DNS.** Anything that can take more than
  ~1 ms goes to `spawn_blocking` (gravity parse/compile, regex set compile). DNSSEC
  signature checks (M9) run inline at tens of µs each; M9 measures before deciding.
- Only one core serves DNS. Acceptable for the target load; the scale-out path above is
  the way back.
- `Rc` types can't cross into the API or the store thread. Each such access is a
  message, written down in the owning module's spec.
- `LocalRuntime` can't drive a `LocalSet`. Nothing needs one.
