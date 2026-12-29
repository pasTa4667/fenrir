# Module spec: api and CLI (M5)

> Written for M5.1, approved by Felix (Gate G5, plan §13.2). Built in M5.2–M5.14.
> Package `fenrir-api` in `crates/api`, CLI in `crates/fenrir`. Access: ADR-009. Daemon side:
> SPEC-daemon §13. Signatures are contracts, not code to add ahead of its task.

## 1. Scope

The API lets the CLI read and change a running daemon **on the same machine**. The CLI in the same
binary is its **only** client. That keeps it small: no versioning, no separate DTO layer, no login.
From another computer, use SSH: `ssh pi sudo fenrir status`.

**Left out on purpose** (add when something needs it): REST routes per entity, paging, machine
error codes, remote access, TLS (D4), an off switch, metrics export, server push.

## 2. Endpoints

JSON over HTTP/1.1 on `127.0.0.1`. **Every** request needs `Authorization: Bearer <token>` (ADR-009).

| Endpoint | Request | Response | CLI |
|---|---|---|---|
| `GET /api/status` | | §4 | `status` |
| `GET /api/state` | | `fenrir_store::Managed` | every `list` |
| `POST /api/edit` | one `Edit` (§3) | `{"changed": bool}` | every `add`, `set`, `remove`, … |
| `POST /api/gravity` | | 202 `{"run": n}` | `gravity update` |
| `POST /api/blocking` | `{"enabled", "for_secs"?}` | | `blocking on`, `blocking off` |
| `GET /api/explain` | `?name&qtype&client` | §5 | `query` |
| `GET /api/log` | `?after&limit` | §6 | `log tail` |
| `GET /api/history` | `?since&until&client&domain&blocked&limit` | §6 | `log search` |

**Status codes:** 200 or 202; 400 invalid input; 401 no valid token; 404; 409 conflict,
such as a group still in use; 413 body too large; 503 the daemon's queue is full. Our own errors
have the body `{"error": "text for humans"}`. axum's built-in rejections (bad JSON, unknown path)
stay plain text. The CLI prints either one.

## 3. Edits

One endpoint and one type cover every change. The daemon applies an `Edit` to a copy of the state,
validates the whole result, saves it and publishes it (SPEC-daemon §13.1).

```rust
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Edit {
    SetRule { kind: u8, name: String, groups: u64 },      // kind as in SPEC-store: 0..=3
    RemoveRule { kind: u8, name: String },
    AddAdlist { source: String, allow: bool, groups: u64 },
    SetAdlist { id: u16, enabled: bool },
    RemoveAdlist { id: u16 },
    SetGroup { id: Option<u8>, name: String, enabled: bool }, // None = new group
    RemoveGroup { id: u8 },
    SetClient { network: String, groups: u64 },
    RemoveClient { network: String },
    AddRecord { name: String, rrtype: u16, value: String, ttl: u32 },
    RemoveRecord { id: u32 },
    SetRoute { suffix: String, servers: String },         // newline-separated, as in SPEC-store
    RemoveRoute { suffix: String },
}
```

- **`Set…` adds or changes, `Remove…` of something missing is fine.** Both return
  `"changed": false` if nothing changed, so repeating a command is harmless.
- **The store's types are the JSON types** (they gain `Serialize`). Groups stay a bit mask, as in the
  seed file; the CLI shows and accepts names. A JavaScript client would round masks above 2⁵³, so
  a web UI would need lists of IDs.
- **IDs:** the daemon picks the lowest free one. For adlists see SPEC-daemon §13.2.
- **Names** are normalized with `fenrir_gravity::normalize` (lowercase, IDNA). Records, routes,
  regexes and networks are checked by the policy build, as the seed file is today.
- **`AddAdlist` for a URL that's already there** changes its groups. Changing between block and allow
  is refused (409): remove it first.
- **`AddAdlist` accepts only `http://` and `https://`.** Otherwise anyone with a token could make the
  daemon read local files.
- **Group 0 can't be removed.** Removing a group that something still uses gives 409 and names the
  users.
- `AddAdlist`, and enabling a list, start a gravity update. Other edits don't need one.

## 4. Status

`GET /api/status` is the one overview. It has: version, uptime, blocking (on, off, or paused with
seconds left), gravity (entries, `running`, number of the last finished `run`, and one result per
list), totals per query status, top domains, top blocked domains and top clients, dropped log
events, and one line per upstream (address, smoothed round-trip time, healthy or not).

Counts cover the time since the daemon started. Top lists are estimates from the query log's
sketch, and each entry carries its maximum error.

A list result is `updated`, `unchanged`, `stale` (download failed, last good copy used) or
`skipped` (failed, no copy), plus the error text. Results live in memory only.

## 5. Explain

`GET /api/explain` runs the same `PolicySnapshot::decide` as a real query, for the given client
(default: an unknown client, so the default group). It returns the decision and the rule or adlists
behind it. Adlists come from the gravity file's own list bits, so no list file is searched. It sends
no DNS query and isn't logged. It doesn't follow CNAMEs, and the CLI says so.

## 6. Query log

- **`/api/log`** reads the in-memory ring. `after` is a sequence number; without it, the newest
  `limit` events are returned. The response is `{"next", "missed", "events"}`, where `missed` counts
  events the ring dropped before they were read. The CLI polls once a second and filters by itself, starting with the last ten matching events.
- **`/api/history`** reads `queries.db`, newest first. `since` and `until` are Unix milliseconds,
  default the last 24 hours. It walks the time index and filters in Rust, stopping at `limit`, at the
  end of the window or after 5 s. `{"complete": false}` means it ran out of time.
- Events newer than the last flush (60 s) are only in `/api/log`. The CLI says so.

## 7. Limits

| Limit | Value | Why |
|---|---|---|
| Listen address | `127.0.0.1`, port 8053 | Only the port is configurable (ADR-009) |
| Connections | 16 | Bounds memory and file descriptors |
| Lifetime of a connection | 30 s | One rule covers slow headers, slow bodies and idle connections |
| Request body | 64 KiB | |
| History searches | one at a time, then 503 | The blocking pool has 2 threads; the other stays free for gravity and edits. The manager checks this, so a client that hangs up doesn't free the slot early |
| Waiting requests to the daemon | 16, then 503 | |
| Log page, history rows | 1,000 | |

Apart from the port, these are constants, not config.

## 8. Implementation shape

- axum on the DNS runtime (ADR-001's finding). Handlers hold only `Send + Sync` state: a bounded
  `mpsc` sender to the daemon and the token.
- **One request enum, one channel:** `enum Request { Edit(..), State(..), Status(..), … }`, each with
  a `oneshot` reply. The manager task answers them (SPEC-daemon §13.1).
- A small `axum::serve::Listener` wraps tokio's and enforces the connection cap and the 30 s lifetime.
- `fenrir-api` depends on `store` only, for the types. The daemon fills in the rest.

## 9. CLI

```
fenrir serve | check-config
fenrir status                                    (alias: stats)
fenrir allow|deny  list | add NAME | remove NAME    [--regex | --wildcard] [--group G]…
fenrir adlist      list | add URL [--allow] [--group G]… | enable ID | disable ID | remove ID
fenrir group       list | add NAME | rename G NEW | enable G | disable G | remove G
fenrir client      list | set IP-OR-NETWORK --group G… | remove IP-OR-NETWORK
fenrir record      list | add NAME TYPE VALUE [--ttl S] | remove ID
fenrir route       list | add SUFFIX SERVER… | remove SUFFIX
fenrir gravity update
fenrir query NAME [--type T] [--client IP]
fenrir log tail    [--client IP] [--domain TEXT] [--blocked]
fenrir log search  [--client IP] [--domain TEXT] [--blocked] [--since 24h] [--until 0s] [--limit N]
fenrir blocking on | off [--for 5m]
```

- **Global options:** `--config` (default `/etc/fenrir/fenrir.toml`) and `--json` (print the response
  as it is).
- The CLI speaks HTTP/1.0 over a plain socket. It needs no TLS, and so no HTTP client that loads
  certificates.
- The CLI reads the port and data directory from the config, then the token from
  `<data_dir>/cli.token`.
- `--wildcard example.com` stores the regex `(^|\.)example\.com$` (SPEC §1.2).
- Times are shown as ages ("12s ago"), and durations are a number with `s`, `m`, `h` or `d`. That
  avoids a date library.
- `gravity update` waits for the run to finish, then prints one line per list. It exits with 1 if a
  list was `stale` or `skipped`.
- Errors go to stderr with exit code 1. "Daemon not running" and "can't read the token, try sudo" get
  their own messages.
- The offline `gravity update --config` from M4 is **removed**: the daemon now updates by itself and
  on request. `bench/m4.py` changes with it.

## 10. Verification

- **Security:** a test walks every route and expects 401 with a missing, wrong or old token. Each
  limit in §7 has a test.
- **End to end:** the real binary against a daemon on loopback. For every `Edit`: the change shows in
  the next DNS answer and is still there after a restart.
- **DNS first:** DNS keeps answering while the API is at each of its limits.
