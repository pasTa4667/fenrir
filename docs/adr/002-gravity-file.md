# ADR-002: Gravity as a hashed, sorted, memory-mapped struct-of-arrays file

- **Status:** Accepted (M2.2, autonomous M2 run: see `decision-log.md`)
- **Date:** 2026-12-17
- **Milestone:** M2 (blocklist), M4 (gravity compiles and hot-swaps it)
- **Spec:** [`SPEC-blocklist.md`](../../SPEC-blocklist.md)

## Context

"Gravity" is the union of every subscribed adlist: typically 100k–1M domains, in a few
dozen lists. Fenrir must answer "is this name on any list, and on which ones?" for every
query, on a Raspberry Pi Zero 2 W with **512 MB RAM** and an RSS target under 30 MB
(SPEC §7.3), and it must start serving in under 1 s with a 1M-domain gravity (SPEC §12.2).

Three facts shape the design:

1. **Entries come in two kinds** (D1): a plain domain matches only itself, and an ABP entry
   `||example.com^` matches the domain and every subdomain. Pi-hole walks the query's
   suffixes only if gravity has at least one ABP entry.
2. **Membership is per adlist.** Adlists belong to groups, groups to clients (M4), so the
   answer must be the *set* of adlists that contain the name, not a yes/no.
3. **Allowlist subscriptions ("antigravity")** are adlists too (A4). An antigravity hit
   cancels gravity and regex deny, but not exact deny (D1).

## Decision

A single binary file, `gravity.bin`, memory-mapped read-only:

- **Hashes, not names.** Each entry is the 64-bit xxh3 hash of the normalized name
  (lowercase, no trailing dot). Exact entries are hashed with **seed A**, ABP suffix entries
  with **seed B**, so `example.com` and `||example.com^` are different keys in **one** sorted
  array.
- **Struct of arrays.** A sorted `[u64]` of hashes, then a parallel `[u16]` of adlist-set
  ids, then a table of distinct adlist sets (bitsets, bit *i* = adlist *i*). One binary
  search over the hashes answers an exact lookup; its top levels stay in the CPU cache.
- **Header flag.** Bit 0 of `flags` is set iff the file has a suffix entry; only then does a
  lookup walk the name's suffixes (one more binary search per label).
- **Allow lists by mask (A4 option c).** Allow adlists' entries go into the same file. The
  file doesn't know which adlists are allow lists: the policy snapshot holds `block_mask`
  and `allow_mask`, and a lookup's set is tested against both.
- **Checksum.** The file ends with an xxh3 checksum of everything before it, verified on
  every open.
- **Replace by rename only.** The writer writes `gravity.bin.tmp`, fsyncs it, renames it over
  `gravity.bin`, and fsyncs the directory. A mapped file is never modified in place.

The byte layout, limits and API are in `SPEC-blocklist.md`.

## Alternatives considered

| Option | Why not |
|---|---|
| `HashSet<String>` in memory | ~60–80 MB for 1M names (string headers, allocation slack, table load factor): over the whole RSS budget. Rebuilt from text on every start (seconds on a Pi Zero) |
| FST (`fst` crate) | Compact (~3–5 MB) and stores names, but a new dependency, slower lookups (one transition per byte), and suffix matching needs a reversed-name FST. Its main advantage, "which list contains X?", is a slow-path CLI question, answered from `lists/*.txt` |
| Bloom filter + names on disk | False positives must be resolved against the real names, which means I/O on the hot path |
| A4 (a): a separate allow file | Two files to swap atomically, two lookups per query |
| A4 (b): a per-entry type flag | Can't express "in a block list *and* an allow list" without a set anyway; the masks already do it |

## Consequences

- **Memory:** 1M entries ≈ 8 MB of hashes + 2 MB of set ids + a few KB of sets ≈ **10 MB**,
  file-backed: the kernel can drop cold pages under pressure and reload them from the SD card.
- **Startup** is `mmap` + a header check + one checksum pass (a few ms for 10 MB), no parsing.
- **No names in the file.** "Which list contains `foo.com`?" reads `lists/*.txt` (slow path).
- **False matches:** two different names share a hash with probability 2⁻⁶⁴ per pair; a
  query is wrongly matched with probability ≈ N / 2⁶⁴ ≈ **5·10⁻¹⁴** for N = 1M (times the
  number of suffixes walked). Accepted.
- **The project's only `unsafe`** (SPEC §8): `Mmap::map`. Memory-mapping is unsafe because
  another process could truncate or modify the file while it's mapped, which is undefined
  behavior in Rust terms and SIGBUS in practice. Fenrir owns the data directory, opens the
  file read-only, and only ever replaces it by rename, so the inode it maps never changes;
  a renamed-over inode stays valid until the last mapping is dropped.
- **Limits:** at most 1,024 adlists (bitsets of 16 words) and 65,536 distinct adlist sets
  (u16 ids). Both give a typed error when the file is built, never a wrong answer.
- **Updates are whole-file.** A gravity update rewrites the file; there are no incremental
  edits. That's the Pi-hole model too (gravity runs weekly).
