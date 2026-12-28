# ADR-009: API access through loopback and a local token file

- **Status:** Accepted. Felix approved it with the M5 docs and dropped remote login
- **Milestone:** M5 (api, cli, daemon)

## Context

The API can change what gets blocked and shows every domain each device at home has looked up. Its
only client is Fenrir's own CLI, used on the Pi, usually over SSH.

## Decision

1. **Loopback only.** The API listens on `127.0.0.1:8053`. The port is configurable, the address isn't.
2. **Every request needs a token,** reading included, because the query log is private and any program
   on the Pi can reach loopback.
3. **The token is a file.** At each start the daemon writes 32 random bytes as hex to
   `<data_dir>/cli.token`, mode 0600, owner `fenrir`. Whoever can read it (root, `fenrir`) could read
   the databases anyway, so it gives nothing away. It's compared in constant time.
4. **It travels in the `Authorization` header, never in a cookie,** so a website open in a browser on
   the same machine can't use it.

## Alternatives

| Option | Why not |
|---|---|
| Password login for remote use | Sessions, hashing, throttling, a LAN listener and its access rule, all to replace `ssh pi sudo fenrir status`. Can be added later without changing the rest |
| Trust every local process | Any program or user on the Pi could read the query log |
| Unix socket with file permissions | No token needed, but the HTTP client in the project is used over TCP, and a later web UI would need TCP too |

## Consequences

- No password, no session handling, and no plaintext HTTP on the network.
- A restart creates a new token. The CLI reads the file on every call, so nobody notices.
- A web UI or remote client would need a new decision here first.
