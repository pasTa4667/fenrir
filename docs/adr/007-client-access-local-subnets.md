# ADR-007: Client access rule: answer only directly connected subnets

- **Status:** Accepted
- **Date:** 2026-12-17
- **Milestone:** M1 (dns-server)

## Context

Fenrir must not be an open resolver. An open resolver gets abused to flood other people's
servers with traffic (DNS amplification). The first draft allowed "private + link-local +
configured networks". That refuses most home devices over IPv6, because they use public
IPv6 addresses (e.g. `2003:e1:…`). Many German ISPs also change the IPv6 prefix on reconnect,
so the prefix can't be written into the config.

Options considered:

| Option | IPv6 with a changing prefix | VPN interface (`wg0`) |
|---|---|---|
| Fixed private ranges + config | Breaks on every prefix change | Must be added by hand |
| **Directly connected subnets** (Pi-hole's "LOCAL" default) + config | Follows the prefix | Automatic |

To notice a new prefix, Fenrir can either re-read its interface addresses when needed, or
subscribe to address changes via Linux netlink. Netlink is Linux-only, needs a macOS fallback
anyway, and is more code.

## Decision

1. A client is allowed if its source address is in at least one of:
   - loopback (`127.0.0.0/8`, `::1`);
   - the subnet of any address configured on one of the host's interfaces (IPv4 and IPv6,
     including link-local), read with `getifaddrs`;
   - `server.extra_networks` from config (CIDR list, empty by default). This is for
     interfaces whose address has no useful prefix, e.g. a `/32` on a tunnel.
2. Everyone else gets `REFUSED` over TCP and UDP. A REFUSED reply is no bigger than the query,
   so it can't be used to amplify an attack.
3. **Lazy refresh.** The subnet list is read at startup. (The original text added "and on SIGHUP";
   dropped for M5, because the refresh below already covers it.) When a query arrives
   from a source that matches nothing, Fenrir re-reads the interfaces (at most once per
   **10 s**) and then decides. This needs no polling timer (§7.1.5) and works on macOS and Linux.
4. No "answer everyone" mode.
5. The list lives in `dns-server` on the runtime thread (runtime-local, no locks). A check is
   a linear scan over a handful of prefixes.

## Consequences

- Works with changing IPv6 prefixes and a future WireGuard interface without config changes.
- A prefix that has been removed stays allowed until the next refresh. That's harmless: the
  address range is gone from the network.
- A flood from outside sources costs at most one `getifaddrs` call per 10 s.
- `getifaddrs` comes from `nix::ifaddrs`, which needs nix's `net` feature. Approved together
  with this decision.
- Changing these defaults later is a security-default change (SPEC §11, "Ask first").
