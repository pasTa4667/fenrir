# Module spec: blocklist

> **Status: approved under Felix's blanket approval for the autonomous M2 run (M2.2);
> review with `decision-log.md`.** Package `fenrir-blocklist`, `crates/blocklist`.
> Implements SPEC §6 (`blocklist`), §7.2; ADR-002; A4 option (c); D1 §2.
> Signatures below are contracts, not code to add ahead of its task.

## 1. Scope and invariants

The blocklist answers one question for the hot path: **which adlists contain this name?**
It knows nothing about allow vs block, groups, clients or DNS: that is `policy`'s job
(ADR-002, A4 option c). It has no dependency on other Fenrir crates (capability map).

| Task | Adds |
|---|---|
| M2.3 | `AdlistId`, `AdlistSet`, `EntryKind`, `BlocklistBuilder`, `BuildError`, `write_atomic`, `WriteError` |
| M2.4 | `Blocklist` (`open`, `from_bytes`, `empty`, `lookup`), `OpenError` |
| M2.5 | proptest model tests, criterion `benches/lookup.rs` |

Invariants:
- A lookup never allocates, never panics, never does I/O beyond page faults on the map.
- Any byte sequence given to `from_bytes`/`open` either validates or returns a typed error.
  Lookups on a validated file can't index out of bounds (every read uses `get`).
- The only `unsafe` in the project is `Mmap::map` in `Blocklist::open` (SPEC §8, §6 below).
- The output of the builder depends only on the *set* of (name, kind, adlist) entries,
  never on their order.

## 2. Names and hashing

Names are given **already normalized** by the caller, with the dns-wire rules: lowercase
ASCII, dotted, no trailing dot (`NameBuf::as_str()`). The blocklist does not normalize:
that would duplicate dns-wire's rules in a crate that doesn't depend on it, and the hot
path passes `QueryView::qname().as_str()`, which is normalized already. The builder still
rejects names that obviously aren't normalized (§4) so a caller bug can't silently produce
entries that never match.

Hash: `xxh3_64_with_seed(name.as_bytes(), seed)` (xxhash-rust, feature `xxh3`):

| Seed | Value | Used for |
|---|---|---|
| A (`SEED_EXACT`) | `0x9E37_79B9_7F4A_7C15` | plain entries: match only the name itself |
| B (`SEED_SUFFIX`) | `0xC2B2_AE3D_27D4_EB4F` | ABP `\|\|d^` / `@@\|\|d^` entries: match `d` and every subdomain |

Both seeds are part of format version 1 and never change within it.

## 3. File format (`gravity.bin`, version 1)

All integers little-endian. Offsets in bytes.

```
offset              size     field
──────────────────  ───────  ──────────────────────────────────────────────────────
0                   8        magic "FNRGRAV\0"
8                   4        version = 1 (u32)
12                  4        hash algorithm id = 1 (xxh3-64, seeds A/B of §2)
16                  8        N = number of entries (u64)
24                  8        M = number of distinct adlist sets (u64)
32                  4        flags (u32): bit 0 = has suffix entries; other bits 0
36                  4        W = words per set (u32), 1..=16
40                  24       reserved, all zero (pads the header to 64 B)
64                  8·N      hashes  [u64], strictly ascending
64+8N               2·N      set_ids [u16], set_ids[i] belongs to hashes[i], each < M
64+10N              P        padding, zero, P = (8 − 10N mod 8) mod 8 ∈ {0,2,4,6}
64+10N+P            8·M·W    sets: M bitsets of W words, bit i of the set = adlist i
end−8               8        checksum = xxh3_64 (seed 0) of all bytes before it
```

- **Alignment:** the header is 64 B, so the hash array starts 8-aligned in a page-aligned
  map; the padding puts the set table on an 8-byte boundary too. The reader still decodes
  with `u64::from_le_bytes` on byte slices, so correctness never depends on alignment (and
  `from_bytes` accepts a `Vec<u8>` of any alignment).
- **Empty file:** N = 0, M = 0, W = 1 is valid (72 bytes); so is an empty `Blocklist`
  without a file (§5).
- W = ⌈(highest adlist id + 1) / 64⌉, at least 1, so a file built from 3 adlists stores
  1-word sets.

## 4. Builder and writer (M2.3)

```rust
pub const MAX_ADLISTS: u16 = 1024;      // 16 words × 64 bits
pub const MAX_SETS: usize = 65_536;     // u16 set ids

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AdlistId(pub u16);           // < MAX_ADLISTS, checked by `add`

/// A set of adlists, bit i = adlist i. Fixed size (128 B), Copy, never allocates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdlistSet { /* [u64; 16] */ }
impl AdlistSet {
    pub const EMPTY: AdlistSet;
    pub fn insert(&mut self, id: AdlistId);   // ids ≥ MAX_ADLISTS are ignored
    pub fn contains(&self, id: AdlistId) -> bool;
    pub fn is_empty(&self) -> bool;
    pub fn intersects(&self, other: &AdlistSet) -> bool;
}
impl BitOr / BitOrAssign / BitAnd for AdlistSet;
impl FromIterator<AdlistId> for AdlistSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind { Exact, Suffix }    // plain domain / ABP `||d^` (or `@@||d^`)

#[derive(Default)]
pub struct BlocklistBuilder { /* Vec<(hash, adlist)>, suffix flag, highest id */ }
impl BlocklistBuilder {
    pub fn new() -> Self;
    pub fn add(&mut self, name: &str, kind: EntryKind, adlist: AdlistId) -> Result<(), BuildError>;
    pub fn entries_added(&self) -> usize;          // before dedupe, for logs
    pub fn build(self) -> Result<Vec<u8>, BuildError>; // the complete file image
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    AdlistOutOfRange(u16),  // id ≥ MAX_ADLISTS
    NotNormalized,          // empty, > 253 bytes, uppercase ASCII, leading/trailing dot, ".."
    TooManySets(usize),     // more than MAX_SETS distinct adlist sets
}

/// tmp → write → fsync → rename → fsync(dir). On error the old file is untouched and the
/// tmp file is removed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), WriteError>;
#[derive(Debug, thiserror::Error)]
pub enum WriteError { NoParent, Io(#[from] io::Error) }
```

**Build:** hash every entry (seed by kind) → sort the `(hash, adlist)` pairs → merge equal
hashes into one entry whose set is the OR of their adlists → number the distinct sets in
order of first appearance along the sorted hashes (so ids are deterministic) → write the
layout of §3 and the checksum. Peak memory ≈ 16 B per added entry (the pair vector) plus
the output (≈ 10 B per distinct entry): ~26 MB for 1M entries, within SPEC §12.2's +64 MB.

**Write:** to `<path>.tmp` in the same directory (a rename is atomic only within one file
system), `File::sync_all`, `rename`, then open the directory and `sync_all` it so the
rename itself survives a power cut (SD cards). A reader that has the old file mapped keeps
its inode until it drops the map.

## 5. Reader and lookup (M2.4)

```rust
pub struct Blocklist { /* backing: Mmap | Vec<u8> | none; N, M, W, flags, section offsets */ }
impl Blocklist {
    pub fn empty() -> Self;                                  // no gravity yet: matches nothing
    pub fn open(path: &Path) -> Result<Self, OpenError>;     // mmap read-only, then validate
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, OpenError>; // same validation
    pub fn lookup(&self, name: &str) -> AdlistSet;           // OR of every matching entry's set
    pub fn len(&self) -> usize;                              // N
    pub fn is_empty(&self) -> bool;
    pub fn set_count(&self) -> usize;                        // M
    pub fn has_suffix_entries(&self) -> bool;
}

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    NotFound,                          // the daemon decides what a missing file means
    Io(io::Error),
    TooShort(usize),                   // < 72 bytes
    BadMagic,
    UnsupportedVersion(u32),
    UnsupportedHash(u32),
    BadHeader(&'static str),           // W out of 1..=16, unknown flag bits, reserved ≠ 0,
                                       // N > 0 with M = 0
    SizeMismatch { expected: Option<u64>, actual: u64 }, // None: N/M/W overflow u64
    BadPadding,                        // padding bytes ≠ 0
    ChecksumMismatch,
}
```

**Validation order** (each failure is its own variant, no panic, no partial result):
size ≥ 72 → magic → version → hash id → header fields (W, flags, reserved, M) → exact size
from N, M, W with checked arithmetic → zero padding → checksum. Set ids < M and the hash
order aren't re-checked (O(N)): the checksum covers corruption, and lookups treat an
out-of-range set id as the empty set, so even a crafted file can't cause a panic or an
out-of-bounds read.

**Lookup** for a normalized `name`:
1. Binary-search `xxh3(name, A)` in `hashes`.
2. Only if flag bit 0 is set: for every suffix of `name` at a label boundary, `name`
   itself included (`a.b.c`, `b.c`, `c`), binary-search `xxh3(suffix, B)`.
3. OR the bitsets of every hit (W words each) into one `AdlistSet`.

The root name `""` matches nothing. Cost: one binary search (~20 steps for 1M), plus one
per label when the file has suffix entries. No allocation.

**Checksum on every open** (decided): about 5 ms for 10 MB on the Pi Zero (xxh3 ≈ 2 GB/s);
it catches SD-card corruption before a wrong answer, and it pre-faults the pages that the
first lookups will touch anyway.

## 6. `unsafe` and its safety argument

`Blocklist::open` is the only function with `#[allow(unsafe_code)]`, and `Mmap::map` is
its only unsafe call. A memory map is unsafe because the bytes can change underneath safe
Rust code if another process modifies or truncates the file (SIGBUS in practice). The
`// SAFETY:` comment states the argument:
- the file is opened read-only;
- Fenrir owns its data directory and replaces `gravity.bin` only with `write_atomic`
  (rename), never by writing in place or truncating;
- after a rename, the mapped inode stays alive and unchanged until the last `Blocklist`
  holding the map is dropped (POSIX semantics, Linux and macOS).

Anyone else writing into `/var/lib/fenrir` breaks the argument; the deploy guide (M5)
makes the directory owned by the `fenrir` user.

## 7. Limits

| Limit | Value | Past it |
|---|---|---|
| adlists | 1,024 (ids 0..=1023) | `BuildError::AdlistOutOfRange` |
| distinct adlist sets | 65,536 | `BuildError::TooManySets` |
| entries | bounded by memory (N is u64) | — |
| name length | 253 bytes (dotted, RFC 1035 §2.3.4) | `BuildError::NotNormalized` |

## 8. Tests and benchmarks

- **M2.3 (unit):** golden bytes of a 3-entry file (one exact, one suffix, two adlists);
  shuffled input → identical bytes; one hash from two adlists → one entry with both bits;
  identical sets share an id; flag set iff a suffix entry exists; `AdlistOutOfRange`,
  `NotNormalized`, `TooManySets` (with a test-only lower limit); `write_atomic` into a
  read-only directory fails and leaves the old file intact and no `.tmp`.
- **M2.4 (unit):** `||example.com^` matches `example.com` and `a.b.example.com`, not
  `notexample.com` or `com`; an exact entry doesn't match subdomains; two matching entries
  OR their bits; with the flag clear no suffix search runs (a counting probe in tests);
  each `OpenError` variant from a crafted file (flipped byte, truncation, wrong version,
  N too large, bad padding, …) and never a panic; `open` of a missing path → `NotFound`;
  `open` round-trips a written file.
- **M2.5:** proptest model (random entries → build → `from_bytes`, lookups equal a
  `HashMap` model of the exact and suffix rules); proptest robustness (`from_bytes` on
  arbitrary bytes and on valid files with random byte flips never panics); criterion
  `benches/lookup.rs` with 1M synthetic entries: exact hit, miss, miss walking 5 suffixes,
  and the file size.

## 8a. As built (M2.3–M2.5)

- `#![deny(clippy::indexing_slicing)]` covers the whole crate: the file is untrusted input
  (decision-log #42). `Blocklist` implements `Debug` (counts only, never the bytes).
- Measured (M2.5, Mac): exact lookup 23 ns, a 5-suffix miss 134 ns, 1M entries =
  10,000,472 B, built in 128 ms (`bench/results/2026-12-17-M2.md`).
- The read-only-directory test skips itself when the process can write there anyway (root
  in a container, decision-log #43).

## 9. Decisions (settles the blocklist rows of plan §10.5)

1. **Seeds** A = `0x9E37_79B9_7F4A_7C15`, B = `0xC2B2_AE3D_27D4_EB4F` (§2).
2. **Adlist limit 1,024** (W ≤ 16 words, W stored in the header). **Set limit 65,536**;
   both are typed build errors (§7).
3. **Checksum verified on every open** (§5).
4. **A missing file is `OpenError::NotFound`**; the daemon decides (M2: it always compiles
   at startup, so it never happens there).
5. **`lookup` returns an `AdlistSet` by value** (128 B, Copy): the OR of all matches.
   Policy tests it against its masks.
6. **The builder takes normalized names** and only rejects obvious violations (§2, §4).

## 10. M5 addition

`Blocklist::adlists() -> AdlistSet`: the union of the file's set table, i.e. every adlist with at
least one entry. The daemon uses it to pick free adlist IDs (SPEC-daemon §13.2). Written for M5.1,
approved by Felix.
