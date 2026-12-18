//! Regex allow/deny lists (SPEC §1.2 steps 2 and 7, SPEC-policy §6).
//!
//! Pi-hole matches its regex lists with POSIX ERE, case-insensitively, and the first
//! matching entry in list order counts. Rust's `regex` is close to ERE (it has the
//! `[[:alpha:]]` classes) but has no back-references, and FTL's `;querytype=` style
//! options aren't regex at all: both are rejected with a clear error instead of silently
//! matching something else.

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::build::PolicyError;

/// Most patterns per list.
pub(crate) const MAX_PATTERNS: usize = 1_000;
/// Compiled program size limit, per pattern and per set.
const SIZE_LIMIT: usize = 8 << 20;
/// Lazy-DFA cache limit, per pattern and per set.
const DFA_SIZE_LIMIT: usize = 2 << 20;

/// One list: the set answers "does any pattern match?" without allocating; only on a match
/// are the patterns tried one by one for the first index (`RegexSet::matches` allocates).
#[derive(Debug)]
pub(crate) struct RegexList {
    set: RegexSet,
    each: Vec<Regex>,
}

impl RegexList {
    /// A list that matches nothing.
    pub(crate) fn empty() -> Self {
        Self {
            set: RegexSet::empty(),
            each: Vec::new(),
        }
    }

    /// Compiles `patterns` (each already checked by [`check`]) into one list.
    pub(crate) fn compile(list: &'static str, patterns: &[String]) -> Result<Self, PolicyError> {
        if patterns.len() > MAX_PATTERNS {
            return Err(PolicyError::TooManyRegexes {
                list,
                count: patterns.len(),
            });
        }
        if patterns.is_empty() {
            return Ok(Self::empty());
        }
        let set = RegexSetBuilder::new(patterns)
            .case_insensitive(true)
            .size_limit(SIZE_LIMIT)
            .dfa_size_limit(DFA_SIZE_LIMIT)
            .build()
            .map_err(|_| PolicyError::RegexTooBig { list })?;
        let each = patterns
            .iter()
            .map(|p| compile_one(p))
            .collect::<Result<_, _>>()?;
        Ok(Self { set, each })
    }

    /// The index of the first pattern (in list order) that matches `name`.
    pub(crate) fn first_match(&self, name: &str, groups: u64, masks: &[u64]) -> Option<u32> {
        if !self.set.is_match(name) {
            return None;
        }
        let index = self
            .each
            .iter()
            .enumerate()
            .find(|(i, r)| {
                masks.get(*i).is_some_and(|mask| mask & groups != 0) && r.is_match(name)
            })?
            .0;
        u32::try_from(index).ok()
    }
}

/// Checks one pattern the moment it's added, so the error names it.
pub(crate) fn check(pattern: &str) -> Result<(), PolicyError> {
    if pattern.contains(';') {
        return Err(PolicyError::RegexOption {
            entry: pattern.to_owned(),
        });
    }
    if has_back_reference(pattern) {
        return Err(PolicyError::BackReference {
            entry: pattern.to_owned(),
        });
    }
    compile_one(pattern).map(|_| ())
}

fn compile_one(pattern: &str) -> Result<Regex, PolicyError> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(SIZE_LIMIT)
        .dfa_size_limit(DFA_SIZE_LIMIT)
        .build()
        .map_err(|error| PolicyError::BadRegex {
            entry: pattern.to_owned(),
            reason: error.to_string(),
        })
}

/// `\1` … `\9` outside an escaped backslash: a POSIX back-reference.
fn has_back_reference(pattern: &str) -> bool {
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.next().is_some_and(|n| ('1'..='9').contains(&n)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn back_references_are_found_but_escaped_backslashes_are_not() {
        assert!(has_back_reference(r"(a)\1"));
        assert!(!has_back_reference(r"a\\1"));
        assert!(!has_back_reference(r"\.0"));
        assert!(has_back_reference(r"a\\\2"));
    }
}
