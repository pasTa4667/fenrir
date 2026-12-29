# Module spec: encrypted-upstream (M7)

> Written for M7.1 in the autonomous run (decision-log #107, #123). Package `fenrir-encrypted-upstream`
> in `crates/encrypted-upstream`. Decisions: ADR-010. Builds on SPEC-upstream's `Transport`.
> **Size limit:** about 350 lines of code without tests, hard stop at 450.

## 1. Scope

DNS over HTTPS (DoH, RFC 8484) to the default upstreams: each query is an HTTP/2 request inside TLS, so
nobody between Fenrir and the upstream can read or change it. The upstream itself still sees it.

**Left out on purpose:** DNS over TLS (G7-6: HTTP/2 already gives connection reuse and parallel queries,
which DoT would need by hand), DNS over QUIC, discovery of encrypted resolvers, encrypted conditional
routes (home routers don't offer it), serving DoH to clients.

## 2. Interface

```rust
/// Installs the process-wide TLS provider and checks its key exchanges (ADR-006).
pub fn tls_provider() -> Result<(), Error>;
/// Whether `url` can be a DoH server: https, a host, no password, query or fragment.
pub fn is_doh_url(url: &str) -> bool;

pub struct DohTransport { .. }
impl DohTransport {
    /// `url` at address `ip`; `roots` replaces the system's authorities in tests (no config key).
    /// Reads the system's certificates: never call it on the DNS runtime.
    pub fn new(url: &str, ip: IpAddr, roots: &[Vec<u8>]) -> Result<Self, Error>;
}
impl Transport for DohTransport { .. }
```

`tls_provider` moves here from `gravity`'s downloader, so both users share one copy.

## 3. One exchange (RFC 8484 §4)

1. Build the query from the key with **ID 0** (§4.1), and pad it (SPEC-dns-wire §5d). The `query` buffer
   that `Transport` passes is for plaintext transports and isn't used.
2. `POST` it with `Content-Type` and `Accept: application/dns-message`.
3. Accept only status 200, that content type, and a body of at most 65,535 bytes. Everything else is
   `Malformed`. No redirects, no proxy, no cookies.
4. The reply must be a response with ID 0 that repeats the question, as for UDP.
5. Subtract the `Age` header from every TTL (§5.1), and remove padding.

## 4. Connections

- **One HTTP/2 connection per upstream** carries all queries at once. HTTP/1.1 is never used.
- **The IP comes from the config,** so finding the DNS server never needs DNS.
- **A handshake outlives the query that started it.** An attempt may time out after 200 ms
  (SPEC-upstream §6), but a new connection needs about three round trips. So one request per upstream,
  the *keeper*, runs on in its own task for up to 10 s after its attempt gave up, and the next attempt
  finds the finished connection. Other requests end with their attempt, so nothing piles up.
- **Dead connections** are found by HTTP/2 pings, sent every 2 s only while a request is open and given
  3 s to be answered. The keeper keeps a request open for that. Until then, failover asks the next upstream.
- **A connection the server closed** while idle is noticed at once, and the next query opens a new one.
  That isn't a failure of the upstream.
- **Idle connections** close after 60 s. No pings while idle (SPEC §7.1.5).

## 5. Certificates (RFC 8310, strict profile)

- The certificate must be valid for the URL's host name and signed by an authority the **system** trusts.
  No setting weakens this. TLS 1.2 and 1.3 with ADR-006's key exchanges.
- Without any system certificates, creating the transport fails and names the package
  `ca-certificates`.
- A failed handshake is `UpstreamError::Tls` with a text. It tells apart: not valid yet (check the
  clock), expired, wrong name, unknown issuer, anything else. No query bytes are sent before the
  handshake is done.
- **There is no fallback to plaintext.** If every upstream fails, the client gets SERVFAIL.

## 6. The six traps (plan §14.3)

| Trap | Rule | Test |
|---|---|---|
| Handshake longer than the attempt | the keeper, §4 | handshake slower than the attempt: the next one succeeds, one connection |
| Server closes an idle connection | §4 | server closes: the next query works, no failure |
| Wrong clock after boot | checked anew at each handshake, own error text; the time server is configured by IP (`deploy/README.md`) | a certificate that isn't valid yet, then a valid one, without a restart |
| Plaintext leaks elsewhere | adlist lookups use Fenrir's own upstreams (SPEC-daemon §14) | a list host only the fake DoH server knows |
| Length reveals the name | padding, SPEC-dns-wire §5d | every name length; replies are cached without it |
| Old answers | `Age`, §3 | `Age` below and above the TTL |

Not a real clock change but a certificate stands in for the wrong clock: to the TLS library, both look the same.
