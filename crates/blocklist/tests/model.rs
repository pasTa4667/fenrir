//! The builder and reader agree with a plain `HashMap` model of the matching rules, and no
//! input makes the reader panic (SPEC-blocklist §8, M2.5).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test"
)]

use std::collections::HashMap;

use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, BlocklistBuilder, EntryKind};
use proptest::prelude::*;

/// Names over a tiny label alphabet, so entries and queries often share suffixes.
fn name() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop::sample::select(vec!["a", "b", "ex", "com", "x-1"]),
        1..5,
    )
    .prop_map(|labels| labels.join("."))
}

fn kind() -> impl Strategy<Value = EntryKind> {
    prop_oneof![Just(EntryKind::Exact), Just(EntryKind::Suffix)]
}

fn entries() -> impl Strategy<Value = Vec<(String, EntryKind, u16)>> {
    prop::collection::vec((name(), kind(), 0..200u16), 0..60)
}

fn build(entries: &[(String, EntryKind, u16)]) -> Vec<u8> {
    let mut b = BlocklistBuilder::new();
    for (n, k, l) in entries {
        b.add(n, *k, AdlistId(*l)).unwrap();
    }
    b.build().unwrap()
}

/// The rules, written as plainly as possible: an exact entry matches its name; a suffix
/// entry matches its name and every name ending in `.` + its name.
fn model(entries: &[(String, EntryKind, u16)], query: &str) -> AdlistSet {
    let mut by_key: HashMap<(&str, bool), AdlistSet> = HashMap::new();
    for (n, k, l) in entries {
        by_key
            .entry((n.as_str(), *k == EntryKind::Suffix))
            .or_default()
            .insert(AdlistId(*l));
    }
    let mut found = by_key.get(&(query, false)).copied().unwrap_or_default();
    for ((n, suffix), set) in &by_key {
        if *suffix && (query == *n || query.ends_with(&format!(".{n}"))) {
            found |= *set;
        }
    }
    found
}

proptest! {
    #[test]
    fn lookups_match_the_model(entries in entries(), queries in prop::collection::vec(name(), 1..20)) {
        let b = Blocklist::from_bytes(build(&entries)).unwrap();
        for (n, _, _) in &entries {
            prop_assert_eq!(b.lookup(n), model(&entries, n), "entry name {}", n);
        }
        for q in &queries {
            prop_assert_eq!(b.lookup(q), model(&entries, q), "query {}", q);
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(b) = Blocklist::from_bytes(bytes) {
            b.lookup("a.b.ex.com");
        }
    }

    #[test]
    fn flipped_bytes_in_valid_files_never_panic(
        entries in entries(),
        flips in prop::collection::vec((any::<prop::sample::Index>(), 1..=255u8), 1..8),
    ) {
        let mut bytes = build(&entries);
        for (at, mask) in flips {
            let i = at.index(bytes.len());
            bytes[i] ^= mask;
        }
        if let Ok(b) = Blocklist::from_bytes(bytes) {
            for (n, _, _) in &entries {
                b.lookup(n);
            }
        }
    }
}
