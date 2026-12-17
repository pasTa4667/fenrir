//! The `gravity.bin` byte layout, version 1 (SPEC-blocklist §3). Shared by writer and reader.

use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_seed};

/// File magic, the first 8 bytes.
pub(crate) const MAGIC: [u8; 8] = *b"FNRGRAV\0";
/// Format version this crate writes and reads.
pub(crate) const VERSION: u32 = 1;
/// Hash algorithm id: xxh3-64 with the two seeds below.
pub(crate) const HASH_XXH3: u32 = 1;
/// `flags` bit 0: the file has at least one suffix (ABP) entry.
pub(crate) const FLAG_SUFFIX: u32 = 1;
/// Header size; the hash array starts here.
pub(crate) const HEADER_LEN: usize = 64;
/// Trailing xxh3 checksum size.
pub(crate) const CHECKSUM_LEN: usize = 8;

/// Seed A: plain entries, which match only the name itself (SPEC-blocklist §2).
pub(crate) const SEED_EXACT: u64 = 0x9E37_79B9_7F4A_7C15;
/// Seed B: ABP `||d^` entries, which match `d` and every subdomain.
pub(crate) const SEED_SUFFIX: u64 = 0xC2B2_AE3D_27D4_EB4F;

/// Hash of a normalized name as an exact entry.
pub(crate) fn hash_exact(name: &str) -> u64 {
    xxh3_64_with_seed(name.as_bytes(), SEED_EXACT)
}

/// Hash of a normalized name as a suffix entry.
pub(crate) fn hash_suffix(name: &str) -> u64 {
    xxh3_64_with_seed(name.as_bytes(), SEED_SUFFIX)
}

/// The checksum stored in the last 8 bytes, over everything before them.
pub(crate) fn checksum(body: &[u8]) -> u64 {
    xxh3_64(body)
}

/// Zero bytes after the set-id array, so the set table starts on an 8-byte boundary.
pub(crate) fn padding(entries: u64) -> u64 {
    (8 - (entries.wrapping_mul(10) % 8)) % 8
}

/// Total file size for `n` entries and `m` sets of `w` words, or `None` on overflow.
pub(crate) fn file_len(n: u64, m: u64, w: u64) -> Option<u64> {
    let entries = n.checked_mul(10)?.checked_add(padding(n))?;
    let sets = m.checked_mul(w)?.checked_mul(8)?;
    entries
        .checked_add(sets)?
        .checked_add((HEADER_LEN + CHECKSUM_LEN) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_aligns_the_set_table() {
        for n in 0..16 {
            assert_eq!((HEADER_LEN as u64 + 10 * n + padding(n)) % 8, 0, "n = {n}");
        }
        assert_eq!(file_len(0, 0, 1), Some(72));
        assert_eq!(file_len(u64::MAX, 0, 1), None);
    }
}
