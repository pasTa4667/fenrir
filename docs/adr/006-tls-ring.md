# ADR-006: rustls with the ring provider

Status: accepted under the approved autonomous M4 plan.

## Context

Gravity needs authenticated HTTPS. SPEC §3 selects reqwest 0.13 without defaults and
rustls 0.23; the static aarch64-musl target should not need aws-lc's CMake toolchain.

## Decision

Use reqwest `default-features = false`, features `rustls-no-provider`, `http2`, and rustls
`default-features = false`, features `ring`, `std`, `tls12`. Install ring's default provider
before constructing HTTP clients. Never disable certificate or hostname verification.

**Implementation blocker (M4.7):** the selected rustls 0.23.49 deprecates
`crypto::ring::default_provider()` since 0.23.48 because ring has no post-quantum key
exchange. It also deprecates `ClientConfig::builder()`, so implicit provider installation
is not an alternative under the `-D warnings` gate. Do not copy upstream internals,
suppress this warning, or downgrade rustls to evade the gate. Explicit approval is needed
either for a narrowly scoped documented deprecation exception retaining ring, or for a
new provider and the corresponding dependency/cross-build/security review. The M4.7 draft
is uncommitted and the task is not complete.
Reuse one client; set total timeouts and bound redirects/response bytes. HTTP is allowed
for explicit administrator-selected adlist URLs; reject HTTPS-to-HTTP redirects.
No proxy environment or extra resolver dependency is needed for gravity.

Use the dependency's pinned source/feature manifest to verify available feature names;
a name removed by a compatible update must be resolved explicitly, not by enabling
reqwest defaults (which would silently select a different crypto provider).

## Consequences

Crypto provider choice is explicit. Reqwest 0.13.5 uses rustls-platform-verifier and the
OS trust store (install `ca-certificates` on minimal Linux images), not embedded roots.
Cross-compilation and a real HTTPS adlist fetch are checked before M4 closes. M7 can reuse
the provider for DoT/DoH. No TLS for the M5 LAN API is introduced here (D4).

Sources: [reqwest TLS](https://docs.rs/reqwest/0.13.0/reqwest/#tls),
[rustls ring](https://docs.rs/rustls/0.23.35/rustls/crypto/ring/index.html).
