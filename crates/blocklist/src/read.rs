//! Opening, validating and searching a `gravity.bin` image (SPEC-blocklist §5).

use std::fs::File;
use std::io;
use std::path::Path;

use memmap2::Mmap;

use crate::format::{
    CHECKSUM_LEN, FLAG_SUFFIX, HASH_XXH3, HEADER_LEN, MAGIC, VERSION, checksum, file_len,
    hash_exact, hash_suffix, padding,
};
use crate::set::{AdlistSet, SET_WORDS};

/// Why a file was rejected. Each check of SPEC-blocklist §5 has its own variant.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The file doesn't exist. The caller decides what that means (e.g. "no gravity yet").
    #[error("gravity file not found")]
    NotFound,
    /// Opening or mapping the file failed.
    #[error(transparent)]
    Io(io::Error),
    /// Smaller than an empty file (header + checksum, 72 bytes).
    #[error("file too short: {0} bytes")]
    TooShort(usize),
    /// The first 8 bytes aren't `FNRGRAV\0`.
    #[error("not a gravity file (bad magic)")]
    BadMagic,
    /// A format version this build can't read.
    #[error("unsupported format version {0}")]
    UnsupportedVersion(u32),
    /// A hash algorithm this build doesn't know.
    #[error("unsupported hash algorithm {0}")]
    UnsupportedHash(u32),
    /// A header field is out of range (set width, flags, reserved bytes, set count).
    #[error("bad header: {0}")]
    BadHeader(&'static str),
    /// The size doesn't match N, M and W; `expected` is `None` if they overflow.
    #[error("file size {actual} doesn't match the header (expected {expected:?})")]
    SizeMismatch {
        /// The size the header implies.
        expected: Option<u64>,
        /// The real size.
        actual: u64,
    },
    /// The padding before the set table isn't zero.
    #[error("bad padding")]
    BadPadding,
    /// The trailing checksum doesn't match the contents.
    #[error("checksum mismatch")]
    ChecksumMismatch,
}

/// Where the bytes live.
enum Backing {
    None,
    Bytes(Vec<u8>),
    Map(Mmap),
}

/// A validated, read-only gravity file: which adlists contain a name?
pub struct Blocklist {
    backing: Backing,
    entries: usize,
    sets: usize,
    words: usize,
    has_suffix: bool,
    /// Offset of the set-id array (the hash array starts at `HEADER_LEN`).
    ids_at: usize,
    /// Offset of the set table.
    sets_at: usize,
}

impl Blocklist {
    /// A blocklist with no entries ("no gravity yet"): matches nothing.
    pub fn empty() -> Self {
        Self {
            backing: Backing::None,
            entries: 0,
            sets: 0,
            words: 1,
            has_suffix: false,
            ids_at: HEADER_LEN,
            sets_at: HEADER_LEN,
        }
    }

    /// Maps `path` read-only and validates it.
    #[allow(unsafe_code)]
    pub fn open(path: &Path) -> Result<Self, OpenError> {
        let file = File::open(path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => OpenError::NotFound,
            _ => OpenError::Io(error),
        })?;
        // SAFETY: mapping is unsound only if the file changes while mapped (SPEC-blocklist
        // §6). It's opened read-only, and Fenrir owns its data directory and replaces
        // gravity.bin only by rename (`write_atomic`), never in place or by truncation. A
        // renamed-over inode stays intact until this map is dropped (POSIX).
        let map = unsafe { Mmap::map(&file) }.map_err(OpenError::Io)?;
        Self::validate(Backing::Map(map))
    }

    /// Validates an in-memory image exactly like [`open`](Self::open) (tests, tools).
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, OpenError> {
        Self::validate(Backing::Bytes(bytes))
    }

    fn validate(backing: Backing) -> Result<Self, OpenError> {
        let bytes: &[u8] = match &backing {
            Backing::None => &[],
            Backing::Bytes(b) => b,
            Backing::Map(m) => m,
        };
        let Some(header) = bytes.first_chunk::<HEADER_LEN>() else {
            return Err(OpenError::TooShort(bytes.len()));
        };
        if bytes.len() < HEADER_LEN + CHECKSUM_LEN {
            return Err(OpenError::TooShort(bytes.len()));
        }
        let u32_at = |at: usize| {
            header
                .get(at..at + 4)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_le_bytes)
                .unwrap_or(0)
        };
        let u64_at = |at: usize| {
            header
                .get(at..at + 8)
                .and_then(|s| s.try_into().ok())
                .map(u64::from_le_bytes)
                .unwrap_or(0)
        };
        if header.get(..8) != Some(&MAGIC[..]) {
            return Err(OpenError::BadMagic);
        }
        match u32_at(8) {
            VERSION => {}
            v => return Err(OpenError::UnsupportedVersion(v)),
        }
        match u32_at(12) {
            HASH_XXH3 => {}
            h => return Err(OpenError::UnsupportedHash(h)),
        }
        let (n, m, flags, w) = (u64_at(16), u64_at(24), u32_at(32), u32_at(36));
        if !usize::try_from(w).is_ok_and(|w| (1..=SET_WORDS).contains(&w)) {
            return Err(OpenError::BadHeader("set width outside 1..=16"));
        }
        if flags & !FLAG_SUFFIX != 0 {
            return Err(OpenError::BadHeader("unknown flag bits"));
        }
        if header.get(40..).is_some_and(|r| r.iter().any(|&b| b != 0)) {
            return Err(OpenError::BadHeader("reserved bytes not zero"));
        }
        if n > 0 && m == 0 {
            return Err(OpenError::BadHeader("entries without adlist sets"));
        }
        let actual = bytes.len() as u64;
        let expected = file_len(n, m, u64::from(w));
        if expected != Some(actual) {
            return Err(OpenError::SizeMismatch { expected, actual });
        }
        // The size matched, so every count fits in usize and in the file.
        let (entries, sets, words) = (to_usize(n)?, to_usize(m)?, to_usize(u64::from(w))?);
        let ids_at = HEADER_LEN + 8 * entries;
        let pad_at = ids_at + 2 * entries;
        let sets_at = pad_at + to_usize(padding(n))?;
        if bytes
            .get(pad_at..sets_at)
            .is_none_or(|p| p.iter().any(|&b| b != 0))
        {
            return Err(OpenError::BadPadding);
        }
        let Some((body, sum)) = bytes.split_last_chunk::<CHECKSUM_LEN>() else {
            return Err(OpenError::TooShort(bytes.len()));
        };
        if *sum != checksum(body).to_le_bytes() {
            return Err(OpenError::ChecksumMismatch);
        }
        Ok(Self {
            entries,
            sets,
            words,
            has_suffix: flags & FLAG_SUFFIX != 0,
            ids_at,
            sets_at,
            backing,
        })
    }

    fn bytes(&self) -> &[u8] {
        match &self.backing {
            Backing::None => &[],
            Backing::Bytes(b) => b,
            Backing::Map(m) => m,
        }
    }

    /// The adlists whose entries match the normalized `name`: its exact entry, and, if the
    /// file has suffix entries, the suffix entry of `name` and of every parent domain. The
    /// root name `""` matches nothing. Never allocates.
    pub fn lookup(&self, name: &str) -> AdlistSet {
        self.lookup_counting(name, &mut 0)
    }

    /// [`lookup`](Self::lookup) that counts binary searches into `probes` (tests).
    fn lookup_counting(&self, name: &str, probes: &mut u32) -> AdlistSet {
        let mut found = AdlistSet::EMPTY;
        if name.is_empty() || self.entries == 0 {
            return found;
        }
        self.probe(hash_exact(name), &mut found, probes);
        if self.has_suffix {
            // `a.b.c`, then `b.c`, then `c`: every label boundary, the name itself included.
            let mut rest = name;
            loop {
                self.probe(hash_suffix(rest), &mut found, probes);
                match rest.split_once('.') {
                    Some((_, parent)) => rest = parent,
                    None => break,
                }
            }
        }
        found
    }

    /// Binary-searches `hash` and ORs its set into `found`.
    fn probe(&self, hash: u64, found: &mut AdlistSet, probes: &mut u32) {
        *probes += 1;
        let Some(index) = self.search(hash) else {
            return;
        };
        let bytes = self.bytes();
        let id_at = self.ids_at + 2 * index;
        let Some(&[lo, hi]) = bytes.get(id_at..id_at + 2) else {
            return;
        };
        let set = usize::from(u16::from_le_bytes([lo, hi]));
        // A set id ≥ M can only come from a crafted file: treat it as the empty set.
        if set < self.sets {
            self.add_set(set, found);
        }
    }

    /// ORs row `set` of the set table into `found`.
    fn add_set(&self, set: usize, found: &mut AdlistSet) {
        let at = self.sets_at + 8 * self.words * set;
        for i in 0..self.words {
            if let Some(word) = read_u64(self.bytes(), at + 8 * i) {
                found.or_word(i, word);
            }
        }
    }

    /// Every adlist with at least one entry in this file.
    pub fn adlists(&self) -> AdlistSet {
        let mut all = AdlistSet::EMPTY;
        for set in 0..self.sets {
            self.add_set(set, &mut all);
        }
        all
    }

    /// The index of `hash` in the sorted hash array, if present.
    fn search(&self, hash: u64) -> Option<usize> {
        let bytes = self.bytes();
        let (mut lo, mut hi) = (0, self.entries);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let probe = read_u64(bytes, HEADER_LEN + 8 * mid)?;
            match probe.cmp(&hash) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// Number of entries (N).
    pub fn len(&self) -> usize {
        self.entries
    }

    /// Whether the file has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Number of distinct adlist sets (M).
    pub fn set_count(&self) -> usize {
        self.sets
    }

    /// Whether any entry is an ABP suffix entry (lookups then walk the name's suffixes).
    pub fn has_suffix_entries(&self) -> bool {
        self.has_suffix
    }
}

impl std::fmt::Debug for Blocklist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blocklist")
            .field("entries", &self.entries)
            .field("sets", &self.sets)
            .field("has_suffix", &self.has_suffix)
            .finish_non_exhaustive()
    }
}

fn read_u64(bytes: &[u8], at: usize) -> Option<u64> {
    bytes
        .get(at..at + 8)?
        .first_chunk()
        .map(|b| u64::from_le_bytes(*b))
}

fn to_usize(v: u64) -> Result<usize, OpenError> {
    usize::try_from(v).map_err(|_| OpenError::SizeMismatch {
        expected: Some(v),
        actual: 0,
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "tests: a panic is a failed test")]
mod tests {
    use super::*;
    use crate::{AdlistId, BlocklistBuilder, EntryKind, write_atomic};

    fn image(entries: &[(&str, EntryKind, u16)]) -> Vec<u8> {
        let mut b = BlocklistBuilder::new();
        for &(name, kind, list) in entries {
            b.add(name, kind, AdlistId(list)).unwrap();
        }
        b.build().unwrap()
    }

    fn open(entries: &[(&str, EntryKind, u16)]) -> Blocklist {
        Blocklist::from_bytes(image(entries)).unwrap()
    }

    fn set(ids: &[u16]) -> AdlistSet {
        ids.iter().map(|&i| AdlistId(i)).collect()
    }

    use EntryKind::{Exact, Suffix};

    #[test]
    fn suffix_entry_matches_the_domain_and_its_subdomains_only() {
        let b = open(&[("example.com", Suffix, 3)]);
        assert_eq!(b.lookup("example.com"), set(&[3]));
        assert_eq!(b.lookup("a.b.example.com"), set(&[3]));
        assert!(b.lookup("notexample.com").is_empty());
        assert!(b.lookup("com").is_empty());
        assert!(b.lookup("example.co").is_empty());
    }

    #[test]
    fn exact_entry_does_not_match_subdomains() {
        let b = open(&[("ads.example.com", Exact, 0)]);
        assert_eq!(b.lookup("ads.example.com"), set(&[0]));
        assert!(b.lookup("x.ads.example.com").is_empty());
        assert!(b.lookup("example.com").is_empty());
    }

    #[test]
    fn every_matching_entry_ors_its_set() {
        let b = open(&[
            ("example.com", Suffix, 1),
            ("ads.example.com", Exact, 2),
            ("ads.example.com", Suffix, 70), // a second word
        ]);
        assert_eq!(b.lookup("ads.example.com"), set(&[1, 2, 70]));
        assert_eq!(b.lookup("x.ads.example.com"), set(&[1, 70]));
    }

    #[test]
    fn without_suffix_entries_only_one_search_runs() {
        let b = open(&[("a.b.example.com", Exact, 0)]);
        assert!(!b.has_suffix_entries());
        let mut probes = 0;
        b.lookup_counting("x.a.b.example.com", &mut probes);
        assert_eq!(probes, 1);
        let b = open(&[("other.test", Suffix, 0)]);
        let mut probes = 0;
        b.lookup_counting("x.a.b.example.com", &mut probes);
        assert_eq!(probes, 1 + 5, "exact + one per suffix");
    }

    #[test]
    fn empty_blocklists_match_nothing() {
        for b in [Blocklist::empty(), open(&[])] {
            assert!(b.is_empty() && b.lookup("example.com").is_empty());
        }
        assert!(open(&[("a.test", Exact, 0)]).lookup("").is_empty());
    }

    #[test]
    fn counts_are_reported() {
        let b = open(&[
            ("a.test", Exact, 0),
            ("b.test", Suffix, 1),
            ("c.test", Exact, 0),
        ]);
        assert_eq!(
            (b.len(), b.set_count(), b.has_suffix_entries()),
            (3, 2, true)
        );
    }

    /// A valid 1-entry image (N = 1, so the padding is 6 bytes) with byte `at` changed by
    /// `edit`; the checksum is recomputed unless `keep_sum`.
    fn corrupt(at: usize, edit: impl Fn(&mut u8), keep_sum: bool) -> Result<Blocklist, OpenError> {
        let mut bytes = image(&[("a.test", Exact, 0)]);
        edit(&mut bytes[at]);
        if !keep_sum {
            let body = bytes.len() - 8;
            let sum = checksum(&bytes[..body]);
            bytes[body..].copy_from_slice(&sum.to_le_bytes());
        }
        Blocklist::from_bytes(bytes)
    }

    #[test]
    fn each_corruption_has_its_own_error() {
        let flip = |b: &mut u8| *b ^= 0x01;
        assert!(matches!(corrupt(0, flip, true), Err(OpenError::BadMagic)));
        assert!(matches!(
            corrupt(8, |b| *b = 2, true),
            Err(OpenError::UnsupportedVersion(2))
        ));
        assert!(matches!(
            corrupt(12, |b| *b = 7, true),
            Err(OpenError::UnsupportedHash(7))
        ));
        assert!(matches!(
            corrupt(36, |b| *b = 0, true),
            Err(OpenError::BadHeader(_))
        ));
        assert!(matches!(
            corrupt(36, |b| *b = 17, true),
            Err(OpenError::BadHeader(_))
        ));
        assert!(matches!(
            corrupt(33, flip, true),
            Err(OpenError::BadHeader(_))
        ));
        assert!(matches!(
            corrupt(50, flip, true),
            Err(OpenError::BadHeader(_))
        ));
        assert!(matches!(
            corrupt(24, |b| *b = 0, true),
            Err(OpenError::BadHeader(_))
        ));
        // N = 2: the 96-byte file is too small for it.
        assert!(matches!(
            corrupt(16, |b| *b = 2, true),
            Err(OpenError::SizeMismatch {
                expected: Some(_),
                actual: 96
            })
        ));
        assert!(matches!(
            corrupt(23, |b| *b = 0xff, true),
            Err(OpenError::SizeMismatch { .. })
        ));
        assert!(matches!(
            corrupt(75, flip, false),
            Err(OpenError::BadPadding)
        ));
        assert!(matches!(
            corrupt(64, flip, true),
            Err(OpenError::ChecksumMismatch)
        ));
        assert!(matches!(
            corrupt(95, flip, true),
            Err(OpenError::ChecksumMismatch)
        ));
    }

    #[test]
    fn overflowing_counts_and_truncation_are_rejected() {
        let mut bytes = image(&[("a.test", Exact, 0)]);
        bytes[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            Blocklist::from_bytes(bytes),
            Err(OpenError::SizeMismatch { expected: None, .. })
        ));
        let bytes = image(&[("a.test", Exact, 0)]);
        for len in [0, 10, 71] {
            let short = bytes[..len].to_vec();
            assert!(
                matches!(Blocklist::from_bytes(short), Err(OpenError::TooShort(l)) if l == len)
            );
        }
        let cut = bytes[..bytes.len() - 1].to_vec();
        assert!(matches!(
            Blocklist::from_bytes(cut),
            Err(OpenError::SizeMismatch { .. })
        ));
    }

    #[test]
    fn every_single_byte_change_is_rejected_or_harmless() {
        let bytes = image(&[("a.test", Exact, 0), ("b.test", Suffix, 65)]);
        for at in 0..bytes.len() {
            for value in [0x00, 0x01, 0x80, 0xff] {
                let mut copy = bytes.clone();
                copy[at] = value;
                if let Ok(b) = Blocklist::from_bytes(copy) {
                    b.lookup("x.b.test");
                    b.lookup("a.test");
                }
            }
        }
    }

    #[test]
    fn open_round_trips_and_reports_a_missing_file() {
        let dir =
            std::env::temp_dir().join(format!("fenrir-blocklist-open-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gravity.bin");
        assert!(matches!(Blocklist::open(&path), Err(OpenError::NotFound)));
        write_atomic(&path, &image(&[("example.com", Suffix, 0)])).unwrap();
        let b = Blocklist::open(&path).unwrap();
        assert_eq!(b.lookup("ads.example.com"), set(&[0]));
        // Replacing the file by rename doesn't disturb the open map.
        write_atomic(&path, &image(&[("other.test", Exact, 0)])).unwrap();
        assert_eq!(b.lookup("ads.example.com"), set(&[0]));
        assert!(
            Blocklist::open(&path)
                .unwrap()
                .lookup("ads.example.com")
                .is_empty()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn blocklist_can_be_shared_across_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Blocklist>();
    }
}
