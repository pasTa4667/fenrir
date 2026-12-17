//! Adlist ids and fixed-size sets of them.

use core::ops::{BitAnd, BitOr, BitOrAssign};

/// Words in a full [`AdlistSet`].
pub(crate) const SET_WORDS: usize = 16;

/// Most adlists a blocklist can distinguish: one bit each in a 16-word set.
pub const MAX_ADLISTS: u16 = 1024;

/// One adlist, numbered by the caller (config order in M2, the store's ids from M4).
/// Valid ids are `0..MAX_ADLISTS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AdlistId(pub u16);

/// A set of adlists: bit *i* is adlist *i*. Fixed size (128 bytes) and `Copy`, so lookups
/// and the policy's masks never allocate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AdlistSet {
    words: [u64; SET_WORDS],
}

impl AdlistSet {
    /// The set with no adlists.
    pub const EMPTY: Self = Self {
        words: [0; SET_WORDS],
    };

    /// Adds `id`. Ids at or above [`MAX_ADLISTS`] are ignored (the builder rejects them first).
    pub fn insert(&mut self, id: AdlistId) {
        let (word, bit) = position(id);
        if let Some(w) = self.words.get_mut(word) {
            *w |= bit;
        }
    }

    /// Whether `id` is in the set.
    pub fn contains(&self, id: AdlistId) -> bool {
        let (word, bit) = position(id);
        self.words.get(word).is_some_and(|w| w & bit != 0)
    }

    /// Whether the set has no adlists.
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// Whether the two sets share an adlist.
    pub fn intersects(&self, other: &Self) -> bool {
        self.words.iter().zip(&other.words).any(|(a, b)| a & b != 0)
    }

    /// The raw words, lowest adlists first.
    pub(crate) fn words(&self) -> &[u64; SET_WORDS] {
        &self.words
    }

    /// ORs `word` into word `index`; out-of-range indices are ignored.
    pub(crate) fn or_word(&mut self, index: usize, word: u64) {
        if let Some(w) = self.words.get_mut(index) {
            *w |= word;
        }
    }
}

fn position(id: AdlistId) -> (usize, u64) {
    (usize::from(id.0 / 64), 1 << (id.0 % 64))
}

impl BitOrAssign for AdlistSet {
    fn bitor_assign(&mut self, rhs: Self) {
        for (a, b) in self.words.iter_mut().zip(rhs.words) {
            *a |= b;
        }
    }
}

impl BitOr for AdlistSet {
    type Output = Self;
    fn bitor(mut self, rhs: Self) -> Self {
        self |= rhs;
        self
    }
}

impl BitAnd for AdlistSet {
    type Output = Self;
    fn bitand(mut self, rhs: Self) -> Self {
        for (a, b) in self.words.iter_mut().zip(rhs.words) {
            *a &= b;
        }
        self
    }
}

impl FromIterator<AdlistId> for AdlistSet {
    fn from_iter<I: IntoIterator<Item = AdlistId>>(iter: I) -> Self {
        let mut set = Self::EMPTY;
        for id in iter {
            set.insert(id);
        }
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_contains_and_set_operations() {
        let a: AdlistSet = [AdlistId(0), AdlistId(64), AdlistId(1023)]
            .into_iter()
            .collect();
        assert!(a.contains(AdlistId(64)) && a.contains(AdlistId(1023)));
        assert!(!a.contains(AdlistId(1)) && !a.contains(AdlistId(1024)));
        let b: AdlistSet = [AdlistId(1), AdlistId(1023)].into_iter().collect();
        assert!(a.intersects(&b));
        assert_eq!(a & b, [AdlistId(1023)].into_iter().collect());
        assert!((a | b).contains(AdlistId(1)));
        let mut c = AdlistSet::EMPTY;
        c.insert(AdlistId(5000)); // out of range: ignored
        assert!(c.is_empty() && !c.intersects(&a));
    }
}
