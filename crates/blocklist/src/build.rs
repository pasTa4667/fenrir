//! Compiling entries into a `gravity.bin` image, and writing it without ever exposing a
//! half-written file (SPEC-blocklist §4).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::MAX_SETS;
use crate::format::{
    CHECKSUM_LEN, FLAG_SUFFIX, HASH_XXH3, HEADER_LEN, MAGIC, VERSION, checksum, file_len,
    hash_exact, hash_suffix,
};
use crate::set::{AdlistId, AdlistSet, MAX_ADLISTS};

/// Longest normalized name: 253 dotted bytes (RFC 1035 §2.3.4, 255 wire bytes).
const MAX_NAME_LEN: usize = 253;

/// How an entry matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A plain domain: matches only the name itself.
    Exact,
    /// An ABP entry `||d^` (or `@@||d^` in an allow list): matches `d` and every subdomain.
    Suffix,
}

/// Why the builder rejected an entry or the whole set.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// The adlist id is at or above [`MAX_ADLISTS`].
    #[error("adlist id {0} is out of range (at most {max} adlists)", max = MAX_ADLISTS)]
    AdlistOutOfRange(u16),
    /// The name is empty, too long, has uppercase letters or stray dots: not normalized by
    /// the dns-wire rules, so it could never match a query.
    #[error("name is not normalized")]
    NotNormalized,
    /// More distinct adlist sets than `u16` set ids can number.
    #[error("{0} distinct adlist sets, at most {max} are supported", max = MAX_SETS)]
    TooManySets(usize),
}

/// Collects (name, kind, adlist) entries and compiles them into a `gravity.bin` image.
#[derive(Debug, Default)]
pub struct BlocklistBuilder {
    /// (hash, adlist) per added entry; merged in `build`.
    entries: Vec<(u64, u16)>,
    has_suffix: bool,
    highest_adlist: u16,
}

impl BlocklistBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one entry. `name` must be normalized (lowercase, dotted, no trailing dot).
    pub fn add(&mut self, name: &str, kind: EntryKind, adlist: AdlistId) -> Result<(), BuildError> {
        if adlist.0 >= MAX_ADLISTS {
            return Err(BuildError::AdlistOutOfRange(adlist.0));
        }
        if !is_normalized(name) {
            return Err(BuildError::NotNormalized);
        }
        let hash = match kind {
            EntryKind::Exact => hash_exact(name),
            EntryKind::Suffix => {
                self.has_suffix = true;
                hash_suffix(name)
            }
        };
        self.entries.push((hash, adlist.0));
        self.highest_adlist = self.highest_adlist.max(adlist.0);
        Ok(())
    }

    /// Entries added so far, duplicates included.
    pub fn entries_added(&self) -> usize {
        self.entries.len()
    }

    /// Compiles the entries into a complete file image (SPEC-blocklist §3). The bytes depend
    /// only on the set of entries, not on the order they were added in.
    pub fn build(mut self) -> Result<Vec<u8>, BuildError> {
        self.entries.sort_unstable();
        // Merge equal hashes into one entry whose set holds every adlist it came from, and
        // number distinct sets in order of first appearance (deterministic, since sorted).
        let mut hashes = Vec::new();
        let mut set_ids = Vec::new();
        let mut set_index: HashMap<AdlistSet, u16> = HashMap::new();
        let mut sets: Vec<AdlistSet> = Vec::new();
        let mut entries = self.entries.iter().peekable();
        while let Some(&(hash, adlist)) = entries.next() {
            let mut set = AdlistSet::EMPTY;
            set.insert(AdlistId(adlist));
            while let Some(&(_, more)) = entries.next_if(|(h, _)| *h == hash) {
                set.insert(AdlistId(more));
            }
            let id = match set_index.get(&set) {
                Some(&id) => id,
                None => {
                    let id = u16::try_from(sets.len())
                        .map_err(|_| BuildError::TooManySets(sets.len() + 1))?;
                    set_index.insert(set, id);
                    sets.push(set);
                    id
                }
            };
            hashes.push(hash);
            set_ids.push(id);
        }
        Ok(self.encode(&hashes, &set_ids, &sets))
    }

    fn encode(&self, hashes: &[u64], set_ids: &[u16], sets: &[AdlistSet]) -> Vec<u8> {
        let words = u32::from(self.highest_adlist / 64) + 1; // 1..=16
        let (n, m) = (hashes.len() as u64, sets.len() as u64);
        let len = file_len(n, m, u64::from(words)).unwrap_or(0);
        let mut out = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&HASH_XXH3.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&m.to_le_bytes());
        let flags = if self.has_suffix { FLAG_SUFFIX } else { 0 };
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&words.to_le_bytes());
        out.resize(HEADER_LEN, 0);
        out.extend(hashes.iter().flat_map(|h| h.to_le_bytes()));
        out.extend(set_ids.iter().flat_map(|id| id.to_le_bytes()));
        // Zero padding: the set table starts 8-aligned (same as `padding(n)`).
        out.resize(out.len().next_multiple_of(8), 0);
        for set in sets {
            let used = set.words().iter().take(words as usize);
            out.extend(used.flat_map(|w| w.to_le_bytes()));
        }
        let sum = checksum(&out);
        out.extend_from_slice(&sum.to_le_bytes());
        debug_assert_eq!(out.len() as u64, len);
        debug_assert!(out.len() >= HEADER_LEN + CHECKSUM_LEN);
        out
    }
}

/// A cheap check that `name` looks like a dns-wire normalized name. It catches caller bugs
/// (uppercase, trailing dot) that would otherwise produce entries that never match.
fn is_normalized(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
        && !name.bytes().any(|b| b.is_ascii_uppercase())
}

/// Why [`write_atomic`] failed. The previous file, if any, is untouched.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The path has no parent directory or file name.
    #[error("path has no parent directory or file name")]
    NoParent,
    /// Creating, writing, syncing or renaming failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Replaces `path` with `bytes` so that no reader ever sees a partial file: write
/// `<path>.tmp` → fsync → rename over `path` → fsync the directory (the rename itself must
/// survive a power cut). On any error the old file is untouched and the tmp file removed.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(WriteError::NoParent);
    };
    // Same directory, so the rename stays within one file system and is atomic.
    let mut tmp_name = name.to_os_string();
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    let result = write_then_rename(&tmp, path, bytes).and_then(|()| sync_dir(dir));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(WriteError::Io)
}

fn write_then_rename(tmp: &PathBuf, path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, path)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    // An empty parent means the current directory.
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    File::open(dir)?.sync_all()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, reason = "tests: a panic is a failed test")]
mod tests {
    use super::*;
    use crate::format::{SEED_EXACT, SEED_SUFFIX};

    fn build(entries: &[(&str, EntryKind, u16)]) -> Vec<u8> {
        let mut b = BlocklistBuilder::new();
        for &(name, kind, list) in entries {
            b.add(name, kind, AdlistId(list)).unwrap();
        }
        b.build().unwrap()
    }

    const THREE: [(&str, EntryKind, u16); 3] = [
        ("ads.example.com", EntryKind::Exact, 0),
        ("tracker.test", EntryKind::Suffix, 1),
        ("ads.example.com", EntryKind::Exact, 1),
    ];

    /// The whole layout, byte for byte, with the hash values pinned: a change to the seeds or
    /// the hash function breaks this test, as it would break every existing file.
    #[test]
    fn golden_bytes_for_a_small_file() {
        assert_eq!(SEED_EXACT, 0x9E37_79B9_7F4A_7C15);
        assert_eq!(SEED_SUFFIX, 0xC2B2_AE3D_27D4_EB4F);
        let exact = hash_exact("ads.example.com");
        let suffix = hash_suffix("tracker.test");
        assert_eq!(exact, GOLDEN_EXACT_HASH);
        assert_eq!(suffix, GOLDEN_SUFFIX_HASH);
        let mut want = Vec::new();
        want.extend_from_slice(b"FNRGRAV\0");
        want.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0, 0]); // version 1, xxh3
        want.extend_from_slice(&2u64.to_le_bytes()); // N = 2 (ads.example.com merged)
        want.extend_from_slice(&2u64.to_le_bytes()); // M = 2: {0,1} and {1}
        want.extend_from_slice(&[1, 0, 0, 0, 1, 0, 0, 0]); // flags: suffix; W = 1
        want.resize(64, 0);
        want.extend_from_slice(&suffix.to_le_bytes()); // sorted: suffix < exact
        want.extend_from_slice(&exact.to_le_bytes());
        // Sets are numbered by first appearance along the sorted hashes.
        want.extend_from_slice(&[0, 0, 1, 0]); // set ids 0, 1
        want.extend_from_slice(&[0; 4]); // padding: 64 + 20 + 4 = 88
        want.extend_from_slice(&0b10u64.to_le_bytes()); // set 0 = {1}
        want.extend_from_slice(&0b11u64.to_le_bytes()); // set 1 = {0, 1}
        let sum = checksum(&want);
        want.extend_from_slice(&sum.to_le_bytes());
        assert_eq!(build(&THREE), want);
    }

    const GOLDEN_EXACT_HASH: u64 = 14_700_964_854_638_243_663;
    const GOLDEN_SUFFIX_HASH: u64 = 10_790_283_619_545_611_510;

    #[test]
    fn shuffled_input_gives_identical_output() {
        let mut entries: Vec<_> = (0..200u16)
            .map(|i| (format!("d{}.test", i % 70), i % 3))
            .collect();
        let forward = {
            let mut b = BlocklistBuilder::new();
            for (n, l) in &entries {
                b.add(n, EntryKind::Exact, AdlistId(*l)).unwrap();
            }
            b.build().unwrap()
        };
        entries.reverse();
        entries.rotate_left(37);
        let mut b = BlocklistBuilder::new();
        for (n, l) in &entries {
            b.add(n, EntryKind::Exact, AdlistId(*l)).unwrap();
        }
        assert_eq!(b.build().unwrap(), forward);
    }

    #[test]
    fn duplicates_merge_and_identical_sets_share_an_id() {
        let bytes = build(&[
            ("a.test", EntryKind::Exact, 2),
            ("a.test", EntryKind::Exact, 2),  // exact duplicate
            ("b.test", EntryKind::Exact, 2),  // same set {2} as a.test
            ("c.test", EntryKind::Exact, 70), // W = 2
        ]);
        let n = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let m = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let w = u32::from_le_bytes(bytes[36..40].try_into().unwrap());
        assert_eq!((n, m, w), (3, 2, 2));
        assert_eq!(bytes[32], 0, "no suffix entry, flag clear");
    }

    #[test]
    fn exact_and_suffix_entries_of_one_name_are_separate() {
        let bytes = build(&[
            ("a.test", EntryKind::Exact, 0),
            ("a.test", EntryKind::Suffix, 0),
        ]);
        assert_eq!(u64::from_le_bytes(bytes[16..24].try_into().unwrap()), 2);
        assert_eq!(bytes[32], 1);
    }

    #[test]
    fn empty_builder_gives_a_minimal_file() {
        let bytes = BlocklistBuilder::new().build().unwrap();
        assert_eq!(bytes.len(), 72);
    }

    #[test]
    fn rejects_bad_adlist_ids_and_unnormalized_names() {
        let mut b = BlocklistBuilder::new();
        assert_eq!(
            b.add("a.test", EntryKind::Exact, AdlistId(1024)),
            Err(BuildError::AdlistOutOfRange(1024))
        );
        assert!(b.add("a.test", EntryKind::Exact, AdlistId(1023)).is_ok());
        let long = "a".repeat(254);
        for bad in ["", "A.test", "a.test.", ".a.test", "a..test", long.as_str()] {
            assert_eq!(
                b.add(bad, EntryKind::Exact, AdlistId(0)),
                Err(BuildError::NotNormalized),
                "{bad:?}"
            );
        }
        assert_eq!(b.entries_added(), 1);
    }

    #[test]
    fn more_than_65536_distinct_sets_is_an_error() {
        // Pairs {a, b} of 400 adlists give 79,800 distinct sets; take 65,537 of them.
        let mut b = BlocklistBuilder::new();
        let pairs = (0..400u16).flat_map(|a| (a + 1..400).map(move |b| (a, b)));
        for (i, (x, y)) in pairs.take(MAX_SETS + 1).enumerate() {
            let name = format!("n{i}.test");
            b.add(&name, EntryKind::Exact, AdlistId(x)).unwrap();
            b.add(&name, EntryKind::Exact, AdlistId(y)).unwrap();
        }
        assert_eq!(b.build(), Err(BuildError::TooManySets(MAX_SETS + 1)));
    }

    /// A unique, empty scratch directory under the system temp dir.
    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fenrir-blocklist-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_atomic_replaces_the_file_and_leaves_no_tmp() {
        let dir = scratch("write");
        let path = dir.join("gravity.bin");
        write_atomic(&path, b"old").unwrap();
        write_atomic(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert!(!dir.join("gravity.bin.tmp").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn failed_write_leaves_the_old_file_intact() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("readonly");
        let path = dir.join("gravity.bin");
        write_atomic(&path, b"old").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        // Root ignores directory permissions (e.g. in a container): nothing to test there.
        if File::create(dir.join("probe")).is_ok() {
            eprintln!("skipped: running with privileges that ignore a read-only directory");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            fs::remove_dir_all(dir).unwrap();
            return;
        }
        let result = write_atomic(&path, b"new");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(result, Err(WriteError::Io(_))), "{result:?}");
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert!(!dir.join("gravity.bin.tmp").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn write_atomic_needs_a_file_name() {
        assert!(matches!(
            write_atomic(Path::new("/"), b""),
            Err(WriteError::NoParent)
        ));
    }
}
