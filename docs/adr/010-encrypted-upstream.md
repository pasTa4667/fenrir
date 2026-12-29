# ADR-010: Encrypted upstream through DoH, without a plaintext fallback

- **Status:** Accepted with Gate G7's recommendations (decision-log #107)
- **Milestone:** M7 (encrypted-upstream, daemon, gravity)

## Context

Queries to the upstream resolver cross the ISP's network readable and changeable. DNS over TLS (DoT) and
DNS over HTTPS (DoH) both fix that.

## Decision

1. **DoH only.** `reqwest` is already in the project and brings HTTP/2: one connection, parallel queries,
   certificate checks. DoT would need the same by hand.
2. **Never fall back to plaintext** (RFC 8310's strict profile). Clients get SERVFAIL, and
   `fenrir status` says why. The config refuses to mix encrypted and plaintext default upstreams,
   because failover would be such a fallback.
3. **The upstream's IP is part of the config:** `https://dns.quad9.net/dns-query#9.9.9.9`.
4. **The system's certificates decide** whom to trust. No setting turns the check off.
5. **Adlist downloads look up their hosts through the same upstreams,** not through the system.
6. **DoH to Quad9 is the default** (Felix, G7-2). Plaintext has to be configured.

## Alternatives

| Option | Why not |
|---|---|
| Plaintext if encryption fails | Whoever blocks port 443 to the resolver could read everything, and nobody would notice |
| DoT, or both | About 300 more lines for connection handling. Can be added as another `Transport` |
| Look up the DoH server's name | Needs a DNS server to find the DNS server |
| Built-in certificate list | Goes stale in a binary that is rarely updated |

## Consequences

- A network that blocks the resolver's port 443 has no DNS until the config changes.
- A clock that is far off breaks DNS until it's fixed. The time server must be configured by IP.
- A minimal Linux needs the package `ca-certificates`.
- The last two also concern a fresh install, because DoH is the default. The install guide covers both.
- Conditional routes stay plaintext. They go to the router, inside the LAN.
