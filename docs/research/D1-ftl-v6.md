# D1: Pi-hole FTL v6 semantics (research findings)

> Status: **Findings recorded 2026-12-17**, for review at Gate G2. Feeds `SPEC-policy.md`,
> ADR-002 and SPEC §1.2.
> Source: [`pi-hole/FTL`](https://github.com/pi-hole/FTL) **v6.9**, commit `2a0fcb7`
> (2026-11-11). Line numbers refer to that commit. `dnsmasq_interface.c` = `src/dnsmasq_interface.c`.

D1 asked for five things (SPEC §13.1). Each is answered below, followed by the details we
found along the way that change the plan.

## 1. Decision order

Per client query, in this order (`_FTL_new_query` → `FTL_check_blocking` →
`check_domain_blocked`, `dnsmasq_interface.c:791`, `:1872`, `:1643`):

| # | Step | Result if it matches |
|---|---|---|
| 0 | `pi.hole`, the hostname, `pi.hole.<domain>`, `<hostname>.<domain>` (`:840`) | A/AAAA/ANY → the address of the interface the query arrived on (NODATA if that family is missing). Other types are forwarded. Never blocked, and runs **before** the rate limit |
| 1 | Rate limit (`:953`) | REFUSED (§5) |
| 2 | Blocking globally disabled (`:1875`) | Forwarded. **Special domains are off too** |
| 3 | Exact allow, then regex allow (`:2114`) | Allowed: skips every step below, including special domains |
| 4 | Special domains (`:2124`, §4) | Their fixed reply |
| 5 | Exact deny (`:1653`) | Blocked |
| 6 | Antigravity: exact, then `@@\|\|` suffixes (`:1675`) | **Allowed**: skips gravity and regex deny |
| 7 | Gravity: exact, then `\|\|` suffixes (`:1699`) | Blocked |
| 8 | Regex deny, first match in list order (`:1759`, `regex.c:522`) | Blocked. The regex may force its own reply (§6) |
| 9 | `_esni.<d>` with nothing found by 5–8: run 5–8 on `<d>` (`:2153`) | Blocked with NXDOMAIN |

**Compared with SPEC §1.2:** "allow always wins" holds for exact and regex allow (step 3), and
it also beats special domains. **Antigravity is weaker:** it overrides gravity and regex deny,
but **not exact deny** (step 5 runs first). This fits A4 option (c): an antigravity hit only
needs to cancel the gravity result, and regex deny comes after it.

## 2. ABP entries `||domain^` match subdomains

`in_gravity` (`database/gravity-db.c:1770`) first looks the name up exactly, then tries
`||<suffix>^` for every suffix of the query, TLD first (`gen_abp_offsets`, `:1738`).
`||example.com^` therefore blocks `example.com` **and every subdomain**. Antigravity lists do
the same with `@@||<suffix>^`. The suffix walk only runs if gravity contains at least one ABP
entry (the `abp_domains` flag in gravity's `info` table).

The parser (`tools/gravity-parseList.c:170`, `:477`) accepts only the exact form: the prefix,
a valid domain, then `^`, with nothing else. In an allow list, plain domains are exact allow
entries, `@@||d^` are subdomain allow entries, and `||d^` is invalid. In a block list,
`@@||d^` is invalid. Lines starting with `!`, `#`, `;` or `[` are comments or headers, and
cosmetic rules (`##`, `#$#`, …) are skipped.

**Compared with SPEC:** §1.2 ("gravity entries match exactly") and the blocklist row in §5
("gravity is exact-match") are **wrong for ABP-format lists**. `gravity.bin` has to tell exact
entries from subdomain entries, and a lookup has to walk the suffixes.

## 3. Blocked answers (blocking modes)

`_FTL_make_answer` (`dnsmasq_interface.c:346`), `setup_reply` (`dnsmasq/rfc1035.c:1300`).
There are **five** modes. The default is `NULL` (`config/config.c:719`).

| Mode | A | AAAA | ANY | Other types |
|---|---|---|---|---|
| `NULL` | `0.0.0.0` | `::` | both records | NODATA |
| `IP` | interface IPv4* | interface IPv6* | both | NODATA |
| `IP-NODATA-AAAA` | interface IPv4* | NODATA | NODATA | NODATA |
| `NXDOMAIN` | NXDOMAIN | NXDOMAIN | NXDOMAIN | NXDOMAIN |
| `NODATA` | NODATA | NODATA | NODATA | NODATA |

\* "Interface" means the address of the interface the query **arrived on**, unless
`dns.reply.blocking.force4` / `force6` set a fixed address. For us that's `Request.local`
from M1.20. SPEC §1.2's "IP (a custom address)" is only the override.

**Reply shape:**
- RA=1, AD=0, and AA=1 only when the answer has address records.
- NXDOMAIN and NODATA carry **no SOA**, so they can't be negative-cached.
- Address records use `dns.blockTTL` = **2 s** (`config.c:540`).
- An **EDE** option (RFC 8914, code 15 "Blocked") is added when the query had an OPT
  (`dnsmasq/forward.c:2731`). Its text is `gravity`, `denylist`, `regex` or `special`
  (`… (CNAME)` for CNAME inspection). `dns.blocking.edns` = `NONE` / `CODE` / **`TEXT`** (the
  default, `config.c:734`).

## 4. Special domains

`special_domain` (`dnsmasq_interface.c:1786`). Each one has its own switch, and all are on
by default (`config.c:741–753`):

| Domain | Types | Reply | Source |
|---|---|---|---|
| `use-application-dns.net` | **A and AAAA only** (other types are forwarded) | NXDOMAIN | Mozilla canary |
| `mask.icloud.com`, `mask-h2.icloud.com` | all | NXDOMAIN | iCloud Private Relay |
| `resolver.arpa` **and its subdomains** | all | NODATA | RFC 9462 §4 (Designated Resolvers). **Not in SPEC** |

Related behavior that isn't on the special-domains list:
- `dns.blockESNI` (on by default, `config.c:476`): step 9 of §1.
- Step 0 answers for `pi.hole` and the hostname.

## 5. Rate limit

Code at `dnsmasq_interface.c:953`, reset at `gc.c:311`. Defaults: 1000 queries per 60 s
(`config.c:815`, `:822`), matching SPEC §1.2.
- The response is **REFUSED, over UDP and TCP alike**. Queries are never dropped. This answers A7.
- Each client has a counter, and every interval all counters are reset. Once over the limit, a
  client stays limited until it gets through a whole interval under the limit. Refused queries
  count too.
- Rate-limited queries are **not logged** in the query log. One warning message is logged
  each time a client is limited.
- The rate limit runs before blocking and after the `pi.hole` answers.

## 6. Regex lists

`regex.c`:
- **Dialect** (`:501`): POSIX **ERE** through TRE, case-insensitive. Back-references are
  allowed, except inside an unbounded repeat (`:489`). Rust `regex` has no back-references.
  Its syntax is otherwise very close to ERE, including the `[[:alpha:]]` classes.
- **Matching** (`:522`): the first enabled match in list order wins.
- **Extensions** (`;`-separated options after the pattern, from `:280`):
  - `;querytype=A,AAAA` / `;querytype=!A` (match only these types, or all but these)
  - `;invert`
  - `;reply=NXDOMAIN|NODATA|REFUSED|IP|NONE|<IPv4>|<IPv6>|CNAME,<target>`. `NONE` drops the
    query. `CNAME` answers a synthesized CNAME.

  None of these extensions are in SPEC.

## 7. FTL features outside the plan (for the record)

- **Upstream-blocked detection:** an upstream answer of `0.0.0.0`/`::`, NXDOMAIN without RA,
  or EDE 15 is counted as "blocked upstream" and cached for `dns.cache.upstreamBlockedTTL`
  (1 day). This is a stats feature.
- **`dns.replyWhenBusy`:** how to reply while the gravity DB is busy. We don't need it,
  because `gravity.bin` is memory-mapped and swapped in atomically.
- **Per-(client, domain) decision cache:** FTL caches decisions because every lookup is SQLite.
  We decide per query in memory.
- **`dns.EDNS0ECS`** (on by default): FTL uses the ECS client subnet as the client's identity.
  This matters for M4 groups and clients.
