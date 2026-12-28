# Module spec: policy (M2 scope: global lists)

> **Status: approved under Felix's blanket approval for the autonomous M2 run (M2.6);
> review with `decision-log.md`.** Package `fenrir-policy`, `crates/policy`.
> Implements SPEC §1.2 (as verified by D1, `docs/research/D1-ftl-v6.md`), SPEC §6
> (`policy` row); ADR-002, A4 option (c). Signatures below are contracts, not code to add
> ahead of its task.

## 1. Scope and invariants

Policy answers one question per query: **forward it, or block it, and why?** It's an
immutable snapshot, built off the hot path and published through `ArcSwap` (ARCHITECTURE
§3.1), so a decision takes no lock and never waits.

| Task | Adds |
|---|---|
| M2.9 | crate, `PolicySnapshot`, `PolicyBuilder`, `Decision`, exact allow/deny, gravity + antigravity |
| M2.10 | regex allow/deny |
| M2.11 | special domains, the blocking switch, `blocked_answer` (reply selection) |
| M4 | groups and clients (per-client adlist masks), local records, conditional-forwarding routes |

Invariants:
- `decide` and `blocked_answer` are pure functions of the snapshot and their arguments:
  no I/O, no clock, no interior mutability, **no allocation**.
- A snapshot is `Send + Sync` (it's shared through `ArcSwap` with M4's gravity thread).
- Everything that can be wrong with an entry (a bad domain, a bad regex) is found by
  `PolicyBuilder::build`, never per query.
- Names are dns-wire normalized names (`NameBuf`): lowercase, dotted, no trailing dot.

## 2. The decision (SPEC §1.2 steps 1–7, D1 §1)

`decide` applies these steps in order; the first that matches decides:

| # | Step | Result |
|---|---|---|
| 1 | blocking switched off | `Forward(Disabled)` (special domains are off too) |
| 2 | exact allow, then regex allow (first match) | `Forward(ExactAllow)` / `Forward(RegexAllow(i))` |
| 3 | special domain whose type rule matches (§5) | `Block(Special(kind))` |
| 4 | exact deny | `Block(ExactDeny)` |
| 5 | gravity lookup hits an **allow** adlist (`bits ∩ allow_mask ≠ ∅`) | `Forward(Antigravity)` |
| 6 | gravity lookup hits a **block** adlist (`bits ∩ block_mask ≠ ∅`) | `Block(Gravity)` |
| 7 | regex deny (first match in list order) | `Block(RegexDeny(i))` |
| — | nothing matched | `Forward(NotListed)` |

The gravity lookup runs once (steps 5 and 6 share it). Antigravity beats gravity and regex
deny but not exact deny, exactly as FTL (D1 §1).

```rust
impl PolicySnapshot {
    /// `client` is unused until M4's groups; it's in the signature now so the pipeline
    /// doesn't change then.
    pub fn decide(&self, client: IpAddr, qname: &NameBuf, qtype: u16) -> Decision;
    /// The reply for a blocked query (§4). `local` is the arrival address (`Request.local`).
    pub fn blocked_answer(&self, reason: BlockReason, qtype: u16, local: IpAddr) -> BlockedAnswer;
    pub fn reply(&self) -> &ReplySettings;   // TTL and EDE setting for the writer
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision { Forward(ForwardReason), Block(BlockReason) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardReason { Disabled, ExactAllow, RegexAllow(u32), Antigravity, NotListed }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason { Special(SpecialDomain), ExactDeny, Gravity, RegexDeny(u32) }
impl BlockReason {
    /// The EDE text (RFC 8914 EXTRA-TEXT): "special", "denylist", "gravity", "regex".
    pub fn ede_text(self) -> &'static str;
}
```

The regex index is the entry's position in its configured list, for stats and logs.
ARCHITECTURE §7 sketched `Forward { route }` and `Block { reason, mode }`: routes arrive
with conditional forwarding (M4), and the mode lives in the snapshot, applied by
`blocked_answer`, because only the pipeline knows the arrival address.

## 3. Snapshot contents (M2)

```rust
pub struct PolicySnapshot {
    enabled: bool,
    exact_allow: HashSet<Box<str>>,     // lookups by &str: no allocation
    exact_deny: HashSet<Box<str>>,
    regex_allow: RegexList,             // M2.10
    regex_deny: RegexList,              // M2.10
    gravity: Arc<Blocklist>,            // the mmap lives as long as any snapshot holds it
    block_mask: AdlistSet,              // adlists of type block
    allow_mask: AdlistSet,              // adlists of type allow ("antigravity")
    special: SpecialDomains,            // M2.11
    reply: ReplySettings,               // M2.11
}

/// A regex list: one `RegexSet` answers "does any match?" without allocating; on a match
/// the individual `Regex`es are tried in order for the first index (RegexSet::matches
/// would allocate its result).
struct RegexList { set: RegexSet, each: Vec<Regex> }
```

**Exact lists are `HashSet<Box<str>>`** (decided): manual lists are tens to hundreds of
entries; exact strings have no false matches and need no second hashing scheme. A
`HashSet<NameBuf>` would cost 256 B per entry.

**Global lists only (M2):** every client gets every adlist, so the client's adlist mask is
"all", and the masks are applied directly: blocked iff `bits ∩ block_mask ≠ ∅` and
`bits ∩ allow_mask = ∅`. M4 adds `∩ client_mask` (ARCHITECTURE §5.2).

## 4. Blocking modes and reply selection (M2.11, SPEC §1.2)

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockingMode { #[default] Null, Ip, IpNodataAaaa, NxDomain, NoData }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EdeSetting { None, Code, #[default] Text }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplySettings {
    pub mode: BlockingMode,
    pub force4: Option<Ipv4Addr>,   // IP modes: use this instead of the arrival address
    pub force6: Option<Ipv6Addr>,
    pub ttl: u32,                   // address records, default 2 s (FTL dns.blockTTL)
    pub ede: EdeSetting,
}
```

`blocked_answer(reason, qtype, local)` returns a dns-wire `BlockedAnswer` (SPEC-dns-wire §5a):

- `Special(kind)` → the special domain's fixed reply (§5), whatever the mode.
- Otherwise by mode and qtype (A = 1, AAAA = 28, ANY = 255):

| Mode | A | AAAA | ANY | other |
|---|---|---|---|---|
| `Null` | `0.0.0.0` | `::` | both | NODATA |
| `Ip` | v4 | v6 | v4 and v6 (whichever exist) | NODATA |
| `IpNodataAaaa` | v4 | NODATA | NODATA | NODATA |
| `NxDomain` | NXDOMAIN | NXDOMAIN | NXDOMAIN | NXDOMAIN |
| `NoData` | NODATA | NODATA | NODATA | NODATA |

v4 = `force4`, else `local` if it's IPv4; v6 = `force6`, else `local` if it's IPv6.
**Family mismatch (decided):** when the needed family has no address (an AAAA query that
arrived over IPv4 without `force6`), the answer is NODATA, and ANY carries only the
family that exists. FTL instead looks up the arrival interface's address of the other
family; doing that per query means `getifaddrs` on the hot path, so Fenrir offers
`force4`/`force6` for dual-stack setups instead (Pi-hole parity, §8).

## 5. Special domains (M2.11, SPEC §1.2, D1 §4)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecialDomain { MozillaCanary, ICloudPrivateRelay, DesignatedResolver }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpecialDomains { pub mozilla_canary: bool, pub icloud_private_relay: bool,
                            pub designated_resolver: bool }   // Default: all true
```

| Kind | Names | Types | Reply |
|---|---|---|---|
| `MozillaCanary` | `use-application-dns.net` (exact) | A, AAAA only; other types fall through to step 4 | NXDOMAIN |
| `ICloudPrivateRelay` | `mask.icloud.com`, `mask-h2.icloud.com` (exact) | all | NXDOMAIN |
| `DesignatedResolver` | `resolver.arpa` and every subdomain (label boundary: not `notresolver.arpa`) | all | NODATA |

Each has its own switch. Allow entries (step 2) and the blocking switch (step 1) override
them, because they run first.

## 6. Building a snapshot

```rust
#[derive(Default)]
pub struct PolicyBuilder { /* … */ }
impl PolicyBuilder {
    pub fn new() -> Self;                                    // enabled, no lists, defaults
    pub fn enabled(&mut self, on: bool) -> &mut Self;
    pub fn allow_exact(&mut self, name: &str) -> Result<&mut Self, PolicyError>;
    pub fn deny_exact(&mut self, name: &str) -> Result<&mut Self, PolicyError>;
    pub fn allow_regex(&mut self, pattern: &str) -> Result<&mut Self, PolicyError>; // M2.10
    pub fn deny_regex(&mut self, pattern: &str) -> Result<&mut Self, PolicyError>;  // M2.10
    pub fn gravity(&mut self, list: Arc<Blocklist>, block: AdlistSet, allow: AdlistSet) -> &mut Self;
    pub fn special(&mut self, s: SpecialDomains) -> &mut Self;  // M2.11
    pub fn reply(&mut self, r: ReplySettings) -> &mut Self;     // M2.11
    pub fn build(&self) -> Result<PolicySnapshot, PolicyError>; // compiles the regex sets
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    BadDomain { entry: String, reason: TextNameError },   // dns-wire NameBuf::from_text
    BadRegex { entry: String, reason: String },           // regex syntax error
    BackReference { entry: String },                      // \1..\9: no back-references in Rust regex
    RegexOption { entry: String },                        // ";querytype=" etc.: planned for M4
    TooManyRegexes { list: &'static str, count: usize },  // > 1,000 per list
    RegexTooBig { list: &'static str },                   // compiled set over the size limit
}
```

- Exact names go through dns-wire `NameBuf::from_text` (SPEC-dns-wire §5b): lowercased,
  one trailing dot dropped, invalid labels rejected. An error names the entry.
- **Regex rules (decided):** case-insensitive (`RegexSetBuilder::case_insensitive`); at
  most **1,000 patterns per list**; compiled size limit **8 MiB** per set
  (`size_limit`), DFA cache 2 MiB (`dfa_size_limit`). A back-reference (`\1`–`\9`) or any
  `;` (FTL's `;querytype=`, `;invert`, `;reply=`) is rejected with its own error before
  compiling, so the message is clear.
- **One bad entry fails the build (decided).** In M2 every list entry comes from
  `fenrir.toml`, and a config error should stop startup with a message, not silently
  weaken blocking. Pi-hole skips bad regexes with a warning; Fenrir's M4 API validates on
  insert, so a stored entry is always valid.

## 7. Tests

- **M2.9 (table-driven, D1 order):** exact allow beats exact deny and gravity; exact deny
  beats antigravity; antigravity beats gravity; `@@||d^` allows subdomains while `||d^`
  blocks them; a name in no list is forwarded; an empty blocklist works; invalid names
  are rejected with the entry in the error; `Send + Sync`.
- **M2.10:** `(^|\.)example\.com$` matches apex and subdomains; uppercase patterns match;
  regex allow beats exact deny and gravity; antigravity beats regex deny; the first-match
  index is reported; each rejection (syntax, back-reference, `;` option, count, size); a
  corpus of widely used community regexes compiles and matches as expected.
- **M2.11:** every row of §4's table, including family mismatches and `force4`/`force6`;
  each special domain with its type rule, including `notresolver.arpa`; each switch;
  allow overrides a special domain; blocking off forwards everything.

## 8. Pi-hole parity

| Topic | Pi-hole FTL v6.9 | Fenrir M2 |
|---|---|---|
| Decision order | D1 §1 steps 2–8 | Same (§2). Step 0 (`pi.hole`) arrives with local records (M4); rate limit (step 1) is M4 |
| Groups and clients | per-group adlists and lists | global lists only; groups in M4 |
| Manual lists | database, via web UI / API | `fenrir.toml` in M2; the store in M4 |
| Regex dialect | POSIX ERE (TRE), back-references | Rust `regex`; back-references and `;` options rejected (options planned for M4) |
| Bad regex | skipped with a warning | the snapshot build fails (§6) |
| `IP` mode, other family | the arrival interface's address of that family | NODATA unless `force4`/`force6` (§4) |
| `_esni.` rule | on by default | not implemented (ESNI is obsolete) |
| Blocked QCLASS ≠ IN | answers anyway | NODATA instead of address records (SPEC-dns-wire §5a) |
| Decision cache | per (client, domain) | none: decisions are in-memory and cheap |
| CNAME inspection | yes | M4 |

## 8a. As built (M2.9–M2.11)

- `ReplySettings::ede_for(reason) -> Option<Ede>` maps the EDE setting (`none` / `code` /
  `text`) to the dns-wire option, so the pipeline needs one call. `PolicyError` derives
  `PartialEq`.
- `IP` mode with no address of the needed family returns `BlockedAnswer::Address` with
  neither address, which the writer sends as NODATA (SPEC-dns-wire §5a), as §4 specifies.
- `decide` with a 1M gravity, 100 exact and 20 regex entries: 22 ns (exact deny) to 323 ns
  (regex deny, the last step) on the Mac (`bench/results/2026-12-17-M2.md`).

## 9. Decisions (settles the policy rows of plan §10.5)

1. `decide(client, …)` keeps the `client` parameter, unused until M4 (§2).
2. Exact lists are `HashSet<Box<str>>` (§3).
3. `IP` mode family mismatch → NODATA; `force4`/`force6` cover dual-stack (§4).
4. Regex limits: 1,000 per list, 8 MiB compiled, 2 MiB DFA cache. One bad entry fails the
   snapshot build (§6).
5. Reply selection is `blocked_answer(reason, qtype, local)`, separate from `decide`
   (§2), and returns the dns-wire `BlockedAnswer` type.

## 10. M4 groups, local records, routes and CNAME inspection

A5: 63 group bits (0–62); unknown clients use default bit 0. Socket source IP only, no
trusted ECS. Exact host matches override longest-prefix networks; reject duplicate
canonical networks. Disabled groups clear their bits. Adlist and exact/regex manual rules
apply iff membership intersects client groups. Existing unscoped APIs/config seed group 0.
Keep the existing decision order, including special-domain checks for all clients.

Local records are a separate lookup after blocking checks (also when blocking is off).
Support A/AAAA/PTR and local CNAME chains up to 16 links, rejecting cycles, duplicate
conflicting owner/type data and CNAME/address coexistence. CNAME targets must be locally
defined (Pi-hole's local-target model); unknown target is a configuration error. Build
answers off-runtime for allocation-free lookup/writing; known owner/unsupported QTYPE
returns NODATA. Configured records take precedence over pi.hole/configured hostname,
whose built-in A/AAAA answers use the request arrival address, TTL 60. No upstream lookup
for local answers; AAAA via IPv4 without a configured v6 returns NODATA.

Conditional routes use longest domain-suffix match at label boundaries, including reverse
DNS suffixes; numeric upstream groups have stable IDs 1–255, default 0. Preserve RouteId
through resolver dispatch and include it in in-flight identity. **M4 deliberately bypasses
the response cache on non-default routes**: no cross-route stale/cached answer or per-route
budget multiplication; default-route cache semantics stay unchanged. Routing changes must
also invalidate default-cache reuse when the selected route is not default.

CNAME inspection follows only the answer-section chain reachable from the original qname,
up to 16 links; unrelated answer/additional names do not decide. Reject malformed, cyclic,
conflicting or excessive relevant chains with SERVFAIL. Inspect current client policy on
both fresh and cached responses. Original exact/regex allow or antigravity bypasses chain
blocking, as does disabled blocking; apply target allow/deny precedence otherwise.
Never replace the shared raw cached answer with a client-specific synthesized block.
Walk raw cached wire bytes into fixed-size metadata rather than allocating names on hits;
this avoids duplicating up to 16 inline names per cached entry. Mark chain-blocked query
events separately and synthesize the original question's normal blocked answer/EDE.

## 11. M5 addition

`PolicySnapshot::adlists(client, qname) -> AdlistSet`: the adlists that contain the name and apply to
the client, for `fenrir query` (SPEC-api §5). `decide` uses the same lookup, so the two can't
disagree. Written for M5.1, approved by Felix.
