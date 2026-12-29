# gravity: M4 contract

## Parsing

`fenrir-gravity` accepts local UTF-8 files or HTTP(S) adlists. Parse off-runtime, line by
line, capping a source at 64 MiB, a line at 4096 bytes and all compiled entries at 4 million.
Ignore blank lines and lines beginning `#`, `!`, `;`, `[`. Hosts input begins with an IP
address and has one or more names before an optional `#` comment. Bare domains may have
an inline `#` comment. Exclude hosts aliases localhost, localhost.localdomain, broadcasthost,
ip6-localhost and ip6-loopback (they are not ads). Normalize via IDNA UTS46 to ASCII,
lowercase, strip one trailing dot, then enforce RFC 1035 label/wire lengths and hostname
characters (ASCII alphanumeric, hyphen, underscore). Reject numeric IP literals as names.

ABP accepts **only** `||domain^` in block sources and `@@||domain^` in allow sources. Any
other ABP syntax, mismatched source kind, options/path/wildcard/control bytes or empty
label is invalid. Parser reports accepted/invalid counts; invalid rows are skipped rather
than invalidating a whole established community list. A download with no valid entries
but non-comment input is rejected, to avoid silently replacing a useful list with an HTML
error page. Empty/comment-only lists are valid explicit empty lists. Deduplicate (name,
exact/suffix) per source; blocklist builder merges membership across sources.

## Downloading and files

Reuse a reqwest async client with ADR-006's explicit AWS-LC provider (hybrid PQ and
conventional key exchange, TLS 1.3 and TLS 1.2), normal certificate
validation, no environment proxy, 30-second total timeout, 10-second connect timeout,
and at most 3 redirects. Only HTTP(S) URLs without credentials are allowed; never follow
an HTTPS-to-HTTP redirect. No cookies, compression, external DNS resolver or extra TLS
feature. Bound response bytes both by Content-Length when present and while reading chunks.

Conditional requests use per-source ETag/Last-Modified from the last successful copy
(RFC 9110 §13); store body and metadata together in one atomically replaced UTF-8 cache
file (two validator lines, then body). Validator lines cannot contain CR/LF and are capped
at 8192 bytes each. A cache file is only promoted after parsing and candidate compilation. A 304 without a cached body retries unconditionally once; it is
never treated as an empty list. A malformed validator is ignored, not used as a header.
Unexpected statuses, timeouts, invalid UTF-8, oversized/truncated responses, or parse/build
failure leave the last-good on-disk generation and active snapshot intact. Missing local
sources fail initial compilation/update; a validated existing gravity.bin can still serve
on startup without re-reading every source. HTTP failures may use last-good content but report the source
as stale; no cached body means the update fails. Never log response bodies or credentials.

## Compilation and publication

Store adlist IDs (0..1024), not list order, identify gravity bits. Enabled adlists are built
into a candidate image, including their allow/block kinds. Build/hash/sort and file I/O
run on at most one blocking compile job per update; daemon serializes updates. Use the
existing atomic writer, never mutate an active mapping. Validate/map a candidate before
publishing a replacement policy via ArcSwap. On failure keep the current policy; active
and in-flight readers retain their Arc of the old mapping. A candidate is first created
under a unique name in the data directory; the daemon promotes only after building the
whole next policy. Never acknowledge a successful update before publication.

## Daemon integration and testing

Keep M2 `[[blocking.adlists]] path/kind` seed compatibility. New managed sources may be
URLs. In-process updates are scheduled (default once/day) and serialized. HTTP and filesystem
stages are separate; startup with a compiled valid last-good gravity does not require the
internet. M5 adds API-triggered updates, not a second concurrent publisher, and removes M4's
offline `fenrir gravity update --config ...`. Do not fetch the internet in default tests.

Test hosts/plain/ABP/IDNA/error cases, loopback 200/304/failed/oversized downloads,
last-good behavior, deterministic candidate builds and old-reader lifetime. End-to-end
load verifies zero failed queries during swaps. An explicit real-adlist demo records URL,
time and counts; it is not a hermetic test or a claim about physical-Pi performance.

## Failing lists, M5

> Written for M5.1, approved by Felix. Built in M5.3. Replaces "no cached body means the update fails".

One bad list must not hold back the others. Per enabled list, an update ends in one of:

| Result | When | What goes into the new gravity |
|---|---|---|
| `updated` / `unchanged` | downloaded, or 304 | the new or cached copy |
| `stale` | download or parsing failed, a last good copy exists | the last good copy |
| `skipped` | the same, but there is no copy | nothing from this list |

If every enabled list is `skipped`, nothing is published and the active gravity stays. The 64 MiB
total still fails the whole update. The daemon keeps the last results in memory for `fenrir status`.

`update_gravity` returns the mapped file and the results; it no longer builds or publishes a policy.
The manager does that from the current state (SPEC-daemon §13.3). The state was already validated,
so a new gravity file can't make that build fail.

## Lookups, M7

`Downloader::new` takes the sending half of a `Lookup` channel: a host name and where to send its
addresses. The daemon answers (SPEC-daemon §14). The system's resolver isn't used any more, so list
downloads don't leak their host names past an encrypted upstream. The TLS provider check moved to
`fenrir_encrypted_upstream::tls_provider`.
