# ADR-006: rustls with AWS-LC, hybrid PQ and classical TLS

Status: accepted; Felix explicitly approved the provider change, provided both
post-quantum and conventional peers remain supported. Supersedes the original ring
choice; keep this filename so existing links continue to resolve.

## Context

The original ring choice favored static aarch64-musl cross-compilation. Rustls 0.23.49
deprecates ring's provider factory because it lacks post-quantum key exchange. Silencing
the warning or downgrading would avoid neither the future requirement nor the maintenance
cost. Current non-FIPS AWS-LC documents a C/C++ compiler, not CMake/Go/bindgen, as required
for aarch64-unknown-linux-musl. Verify this with our actual zigbuild toolchain.

## Decision and compatibility contract

Use rustls 0.23 with no defaults, features `aws_lc_rs`, `std`, `tls12`. Keep reqwest
0.13 with no defaults, `rustls-no-provider`, `http2`, installing the AWS-LC provider before
building a client. Use the provider's default groups/cipher suites; do not make a custom
PQ-only allowlist. X25519MLKEM768 must be offered alongside conventional X25519 and P-256.
TLS 1.3 may negotiate the hybrid with a compatible peer or classical KX with a
classical-only peer. Retain TLS 1.2 ECDHE compatibility. Never retry by disabling certificate
validation or enabling obsolete TLS 1.0/1.1.

If another component installed a process-wide provider without both the hybrid and
classical groups, return a startup/configuration error instead of silently losing the
compatibility guarantee. Subsequent M7 consumers must use the same provider contract.

This is hybrid post-quantum **key exchange**, not post-quantum certificate signatures or
DNSSEC. Real PQ negotiation requires peer support; never claim all HTTPS traffic is PQ.
Public adlist URLs and bodies remain untrusted. Keep normal certificate/hostname
verification, OS trust roots (ca-certificates on minimal Linux), bounds and timeouts.

## Verification

- Real in-memory authenticated handshakes with a dedicated public test-only certificate:
  hybrid-only TLS 1.3 server, classical-only TLS 1.3 server and classical TLS 1.2 server.
  Assert negotiated group/protocol, not just connection success.
- Negative cases reject unknown CA, wrong hostname and a peer with no shared group.
- Existing conditional HTTP/cache tests and full fmt/test/clippy/build gate.
- Cross-compile the actual gravity crate (not just the daemon, which does not link it yet)
  for static aarch64-musl and smoke-run there when possible. No physical-Pi claim.
- No deprecated APIs, warning suppressions or dependency downgrade.

Sources: [rustls AWS-LC](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/index.html),
[rustls defaults](https://docs.rs/rustls/latest/rustls/manual/_05_defaults/index.html),
[AWS-LC Linux requirements](https://aws.github.io/aws-lc-rs/requirements/linux.html).
