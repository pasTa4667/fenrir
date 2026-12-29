# Query log: bounded runtime-local intake and durable batches

## Boundary and ownership

`query-log` implements pipeline's existing `QueryEventSink` and depends on pipeline/store;
pipeline does not depend on query-log. This avoids a dependency cycle. The daemon owns the
collector on the same single-thread runtime. Incoming events own an inline NameBuf, client
IP, timestamp, qtype, status, RCODE, protocol, upstream and duration. No string allocation
or database work occurs in `record`.

Use a preallocated runtime-local VecDeque plus Notify, not tokio mpsc (whose segmented
queue may allocate during sustained intake) or std sync_channel (a mutex on the hot path).
Capacity is fixed; full/closed intake drops and counts. No RefCell borrow crosses await.
The collector can wait on Notify or a long flush sleep; no polling timer while idle.

## Bounded memory and A6

Defaults: intake 1024, ring 100,000, pending persistence 100,000; interned domains 16,384
and 2 MiB of name text; clients 4096; top-N sketch 128 entries per dimension. Reject zero
or excessive capacities before allocation. Ring/pending events carry numeric intern IDs
(~32 bytes); domain and client tables reference-count ring and pending ownership. An ID
is recycled only at zero references. Ring wrap releases references; a flush releases its
pending ownership only after converting that batch to owned durable rows. Bound both
pending rows and the in-flight write batch; do not stack unlimited batches.

On table saturation first evict the oldest ring event; if a pending reference still pins
all usable names, drop/count the new event rather than misattribute it. Pending saturation
drops only the persistence copy (counter) while keeping ring/counters when possible. All
caps and drop/failure counters are observable. Interning/sketch work occurs in the
collector, never the request handler. Approximate top-N uses bounded Space-Saving entries
with their own bounded names and a per-entry error estimate, never an exact unbounded map.

## Stable status codes

0 forwarded, 1 cached, 2 gravity block, 3 exact deny, 4 regex deny, 5 special block,
6 local, 7 CNAME block, 8 NOTIMP, 9 REFUSED (non-rate-limit), 10 SERVFAIL.
Rate-limit REFUSED is emitted by dns-server before the handler, so no event exists.
Totals count consumed events; intake drops and intern/persistence drops are separate.

## Persistence and lifecycle

Flush at configurable intervals (default 60 seconds), not per query. One bounded batch
becomes store HistoryRows with domain/client text; at most one store transaction per
interval, including strict 30-day retention pruning. Empty intervals may prune. A queued
batch is not durable until acknowledged. Keep bounded retry state on queue-full/write
failure, count/report failures and eventually apply backpressure/drop counters rather
than grow memory. Shutdown closes intake, drains it and persists remaining batches before
joining the store thread off-runtime; an unrecoverable final flush error is returned.
Stored history never depends on reusable intern IDs. No disk I/O runs on the DNS runtime.

Tests cover queue-full/closed, ring wrap, unique-name churn under entry/byte caps, ID
lifetime with pending batches, top-N ranking/error, failure/retention/final drain/restart.
The pipeline allocation test must exercise the real sink, including queue wrap/drop.

## M5 additions

> Written for M5.1, approved by Felix. Built in M5.10 and M5.11.

- `Log::run` also takes a bounded receiver of `Read` closures, which it runs between two events: that's
  how `status` and `log` read counters and recent events. `Log::recent` returns events after a
  sequence number. An event's sequence number is its position in everything the ring ever held,
  computed from one counter, so events don't grow.
- One more top-N sketch, for blocked domains. Same bounds as the other two.
