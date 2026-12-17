# ADR-005: Resolver dispatch with an enum in the daemon and a generic pipeline

- **Status:** Accepted
- **Date:** 2026-12-17
- **Milestone:** M1 (trait), M8–M9 (new variants)

## Context

The pipeline must ask for an answer on a cache miss without knowing who provides it. The
provider is the forwarder (M1), the recursor (M8), or either one wrapped by the DNSSEC
validator (M9). The original sketch used `dyn Resolve`. You can't call a trait's native
`async fn` through a `dyn` pointer, so that doesn't compile.

Options considered:

| Option | Allocation | Downside |
|---|---|---|
| Enum of resolvers | none | Closed set. Each new wrapper type multiplies the variants |
| Generic pipeline `Pipeline<R: Resolve>` | none | The daemon builds one pipeline per combination unless `R` is a single type |
| Boxed future behind a dyn-compatible wrapper trait | 1 per cache miss | Extra trait. `Pin<Box<dyn Future + 'a>>` lifetime friction |

Speed doesn't decide this: one allocation (~100 ns) is negligible against a cache miss's
upstream round trip (ms). Every resolver is known up front, and DNSSEC is the only planned
wrapper. A VPN would not add a resolver: it affects listeners, the LAN rule, `Transport` or
policy routes.

## Decision

1. `upstream` defines `trait Resolve` with a native `async fn`. No `Send` bound: everything
   runs on one thread (ADR-001).
2. `pipeline` is generic: `Pipeline<R: Resolve>`. It has no dependency on `recursor` or `dnssec`.
3. The daemon (`crates/fenrir`) defines the one concrete type and implements `Resolve` for it
   with a `match`. Two flat enums, so the enum never contains itself:
   ```rust
   enum Base     { Forward(Forwarder<UpstreamTransport>), Recurse(Recursor) } // Recurse at M8
   enum Resolver { Plain(Base), Validated(Validating<Base>) }                 // Validated at M9
   ```
   If the enum contained itself, the async call would recurse and need a boxed future on
   every call.
4. `Transport` works the same way. `Forwarder<T: Transport>` is generic, and the daemon
   defines `enum UpstreamTransport { Udp, Tcp, Dot, Doh }`. The `Dot`/`Doh` variants come from
   `encrypted-upstream` at M7. `upstream` can't hold this enum itself, because that would
   create a dependency cycle.
5. Tests plug fakes (`testkit`) into `Pipeline<R>` directly. They need no test variant.

## Consequences

- No allocation for dispatch. Exhaustive `match`, concrete types, readable compiler errors.
- Adding a resolver means adding a variant in the daemon. That happens 2–3 times over the
  whole project.
- The enum's future is as large as its largest variant. If the recursor's future is large,
  the recursor boxes its own future internally. It needs to anyway, because it resolves
  name-server addresses recursively.
- **Way back:** if wrappers ever multiply, the daemon switches to a boxed `dyn` resolver
  behind `Resolve`. The pipeline and the resolver crates don't change.
