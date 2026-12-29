# store: M4 contract

Approved under the M4 autonomous plan; decisions are recorded in decision-log.md.

## Ownership and API

`fenrir-store` owns `fenrir.db` (managed entities) and `queries.db` (query history).
One dedicated OS writer thread opens both connections, runs migrations before reporting
ready, and receives typed commands on a bounded channel (default 8). Connections never
cross the channel. Async acknowledgements use tokio oneshot; no SQLite runs on the DNS
runtime. Read-only `Reader` connections are opened/used on blocking workers or before the
runtime starts. Public errors distinguish I/O, SQLite, unsupported schema, invalid managed
state, queue-full, closed and writer-panic failures.

Each DB enables WAL, foreign keys, a 5-second busy timeout, `synchronous = NORMAL` and a
1 MiB page cache. Read connections use SQLite READ_ONLY and `query_only`. Version 0 is
migrated in one transaction; version 1 is validated, never recreated. A future version or
an unversioned nonempty database is rejected. No destructive migration is part of M4.

## Initial schema (version 1, before the first migration)

All IDs are stable caller-assigned nonnegative integers. All text is UTF-8. Bounded group
masks use 63 bits (group IDs 0–62), stored losslessly in SQLite INTEGER; default group 0
exists. Assignment bits must reference existing groups. Empty membership is permitted
and means no group. Enabled/allow flags are constrained to 0/1.

`fenrir.db`:

| Table | Columns / constraints |
|---|---|
| meta | key TEXT PRIMARY KEY, value TEXT NOT NULL; `seeded` marks successful initial import |
| groups | id INTEGER PRIMARY KEY CHECK 0..62, name TEXT UNIQUE NOT NULL, enabled INTEGER boolean |
| adlists | id INTEGER PRIMARY KEY CHECK 0..1023, source TEXT NOT NULL, allow INTEGER boolean, groups INTEGER >= 0, enabled INTEGER boolean |
| clients | network TEXT PRIMARY KEY, groups INTEGER >= 0 |
| domains | id INTEGER PRIMARY KEY >= 0, kind INTEGER 0..3 (exact allow/deny, regex allow/deny), name TEXT NOT NULL, groups INTEGER >= 0 |
| local_records | id INTEGER PRIMARY KEY >= 0, name TEXT NOT NULL, rrtype INTEGER (1/5/12/28), value TEXT NOT NULL, ttl INTEGER 0..86400 |
| routes | id INTEGER PRIMARY KEY 1..255, suffix TEXT UNIQUE NOT NULL, servers TEXT NOT NULL (newline-separated numeric socket addresses) |

Schema validation checks required columns through prepared selects and checks foreign-key
integrity. Typed managed-state validation additionally checks group references, duplicate
IDs/names/networks and limits before a transaction. DNS names/regex/client CIDRs/record
semantics are validated by policy before publication, not interpreted by SQLite.

`queries.db`: `queries(id INTEGER PRIMARY KEY, at_ms INTEGER >= 0, client TEXT NOT NULL,
domain TEXT NOT NULL, qtype INTEGER 0..65535, status INTEGER 0..255, rcode INTEGER 0..15,
upstream INTEGER NULL or 0..254, duration_us INTEGER 0..4294967295, protocol INTEGER 0..1)`;
index `(at_ms)`. History stores text so ring ID reuse never corrupts old history.

## Commands and durability

Managed state replacement is a typed validated snapshot, transactionally replacing entity
rows; seed-if-empty executes only once and never overwrites a previously seeded DB.
This avoids a premature CRUD command per M5 endpoint. The reader returns the same typed
snapshot. The writer API will accept targeted commands in M5 only if needed.

History commands insert the whole batch and prune `at_ms < cutoff` in **one transaction**.
The default cutoff is now minus 30 days; retention and the 60-second flush interval belong
to query-log config. Neither store nor logging writes once per query. An acknowledged batch
has committed; failures are returned, never counted as durable. Query-log owns bounded
retry/drop policy. Read queries require a finite row limit, newest first.

Explicit shutdown drains queued commands, closes connections and joins the thread off the
runtime. Channel closure also drains and exits. Writer panic/closed/full queues are
observable; a synchronous API is never called on the DNS runtime. NORMAL WAL durability
survives process restart but the latest transaction can be lost on OS/power failure;
this is the SD-write/durability tradeoff, not a stronger promise.

## Dependencies and verification

Use SPEC-listed `rusqlite = 0.43` with `bundled`, `thiserror`, and tokio `sync` already
approved. Test fresh/reopen/version/corrupt-schema/constraints, typed round-trips,
transaction rollback, read-only enforcement, writer closure, history and retention with
disposable DBs. Default tests never open a real deployment directory.

Sources: [SQLite PRAGMAs](https://www.sqlite.org/pragma.html),
[rusqlite Connection](https://docs.rs/rusqlite/0.43.0/rusqlite/struct.Connection.html).

## M5 additions

> Written for M5.1, approved by Felix. Built in M5.2 and M5.11. No schema change.

- Edits use the existing `replace` with the whole state. It holds a few hundred rows and changes
  only when someone edits it, so targeted commands aren't worth their code.
- `search_history(conn, since, until, limit, deadline, matches)` walks the `at_ms` index newest
  first, applies `matches` in Rust, and returns the rows plus whether it finished. Filtering in Rust
  means no SQL is built from user input, and the deadline is checked on every row.
- The managed types gain `Serialize`; they are the API's JSON types (SPEC-api §3).
