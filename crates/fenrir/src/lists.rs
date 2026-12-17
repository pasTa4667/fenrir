//! List files: the M2 stand-in for M4's gravity downloads (SPEC-daemon §10.2, plan Q7).
//!
//! One entry per line. A plain domain matches only itself; an ABP entry `||example.com^`
//! (`@@||example.com^` in an allow list) matches the domain and every subdomain, the only
//! ABP syntax Pi-hole's gravity accepts (D1 §2). Comment and header lines are skipped, and
//! anything else is counted as invalid rather than failing the whole list.

use fenrir_blocklist::EntryKind;
use fenrir_dns_wire::NameBuf;

use crate::config::AdlistKind;

/// What reading one list found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ListStats {
    /// Entries handed to the caller.
    pub entries: usize,
    /// Lines that are neither entries nor comments.
    pub invalid: usize,
    /// The first invalid line (1-based number, text), for the log.
    pub first_invalid: Option<(usize, String)>,
}

/// Reads list `text` of `kind`, calling `add` for every valid entry. `add` returns `false`
/// to have the entry counted as invalid instead.
pub(crate) fn parse_list(
    text: &str,
    kind: AdlistKind,
    mut add: impl FnMut(&NameBuf, EntryKind) -> bool,
) -> ListStats {
    let mut stats = ListStats::default();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        // Comments and ABP headers (`[Adblock Plus 2.0]`), as FTL's parser skips them.
        if line.is_empty() || line.starts_with(['#', '!', ';', '[']) {
            continue;
        }
        let accepted = entry(line, kind)
            .and_then(|(text, kind)| Some((NameBuf::from_text(text).ok()?, kind)))
            .is_some_and(|(name, kind)| add(&name, kind));
        if accepted {
            stats.entries += 1;
        } else {
            stats.invalid += 1;
            stats
                .first_invalid
                .get_or_insert_with(|| (index + 1, line.to_owned()));
        }
    }
    stats
}

/// The domain text and entry kind of one line, if its syntax fits the list's kind.
fn entry(line: &str, kind: AdlistKind) -> Option<(&str, EntryKind)> {
    let abp = |prefix: &str| {
        line.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix('^'))
            .map(|name| (name, EntryKind::Suffix))
    };
    match kind {
        _ if line.starts_with("@@") && kind == AdlistKind::Block => None,
        AdlistKind::Block if line.starts_with("||") => abp("||"),
        AdlistKind::Allow if line.starts_with("@@||") => abp("@@||"),
        AdlistKind::Allow if line.starts_with("||") => None,
        _ => Some((line, EntryKind::Exact)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str, kind: AdlistKind) -> (Vec<(String, EntryKind)>, ListStats) {
        let mut got = Vec::new();
        let stats = parse_list(text, kind, |name, k| {
            got.push((name.as_str().to_owned(), k));
            true
        });
        (got, stats)
    }

    const LIST: &str = "\
# a comment
! an ABP comment
; another
[Adblock Plus 2.0]

  Ads.Example.COM.  
||tracker.test^
@@||good.test^
0.0.0.0 hosts.test
||broken.test
bad..name
";

    #[test]
    fn block_list_rows() {
        let (got, stats) = read(LIST, AdlistKind::Block);
        assert_eq!(
            got,
            [
                ("ads.example.com".to_owned(), EntryKind::Exact),
                ("tracker.test".to_owned(), EntryKind::Suffix),
            ]
        );
        // `@@||` in a block list, a hosts line, a missing `^`, a bad name.
        assert_eq!((stats.entries, stats.invalid), (2, 4));
        assert_eq!(stats.first_invalid, Some((8, "@@||good.test^".to_owned())));
    }

    #[test]
    fn allow_list_rows() {
        let (got, stats) = read(LIST, AdlistKind::Allow);
        assert_eq!(
            got,
            [
                ("ads.example.com".to_owned(), EntryKind::Exact),
                ("good.test".to_owned(), EntryKind::Suffix),
            ]
        );
        assert_eq!(stats.first_invalid, Some((7, "||tracker.test^".to_owned())));
        assert_eq!(stats.invalid, 4);
    }

    #[test]
    fn rejected_entries_count_as_invalid() {
        let stats = parse_list("a.test\nb.test\n", AdlistKind::Block, |n, _| {
            n.as_str() == "a.test"
        });
        assert_eq!((stats.entries, stats.invalid), (1, 1));
        assert_eq!(read("", AdlistKind::Block).1, ListStats::default());
    }
}
