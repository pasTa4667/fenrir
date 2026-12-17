//! Regex allow/deny lists (SPEC-policy §2 steps 2 and 7, §6, §7 M2.10).

#![allow(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a failed test"
)]

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, BlocklistBuilder, EntryKind};
use fenrir_dns_wire::NameBuf;
use fenrir_policy::{
    BlockReason, Decision, ForwardReason, PolicyBuilder, PolicyError, PolicySnapshot,
};

fn decide(s: &PolicySnapshot, name: &str) -> Decision {
    s.decide(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        &NameBuf::from_text(name).unwrap(),
        1,
    )
}

fn deny_only(patterns: &[&str]) -> PolicySnapshot {
    let mut b = PolicyBuilder::new();
    for p in patterns {
        b.deny_regex(p).unwrap();
    }
    b.build().unwrap()
}

#[test]
fn a_wildcard_matches_the_apex_and_subdomains() {
    let s = deny_only(&[r"(^|\.)example\.com$"]);
    for name in ["example.com", "a.example.com", "a.b.example.com"] {
        assert_eq!(
            decide(&s, name),
            Decision::Block(BlockReason::RegexDeny(0)),
            "{name}"
        );
    }
    for name in ["notexample.com", "example.com.evil.test"] {
        assert_eq!(
            decide(&s, name),
            Decision::Forward(ForwardReason::NotListed),
            "{name}"
        );
    }
}

#[test]
fn patterns_match_case_insensitively() {
    let s = deny_only(&[r"^ADS\.Example\.COM$"]);
    assert_eq!(
        decide(&s, "ads.example.com"),
        Decision::Block(BlockReason::RegexDeny(0))
    );
}

#[test]
fn the_first_match_in_list_order_is_reported() {
    let s = deny_only(&["^zzz", "tracker", r"\.test$"]);
    assert_eq!(
        decide(&s, "a.tracker.test"),
        Decision::Block(BlockReason::RegexDeny(1))
    );
    assert_eq!(
        decide(&s, "a.b.test"),
        Decision::Block(BlockReason::RegexDeny(2))
    );
    assert_eq!(BlockReason::RegexDeny(2).ede_text(), "regex");
}

fn gravity(entries: &[(&str, AdlistId)]) -> Arc<Blocklist> {
    let mut b = BlocklistBuilder::new();
    for &(name, list) in entries {
        b.add(name, EntryKind::Exact, list).unwrap();
    }
    Arc::new(Blocklist::from_bytes(b.build().unwrap()).unwrap())
}

#[test]
fn regex_allow_and_deny_sit_at_their_steps() {
    let mut b = PolicyBuilder::new();
    b.allow_regex(r"^good\.").unwrap();
    b.deny_regex(r"\.test$").unwrap();
    b.deny_exact("good.denied.test").unwrap();
    let block: AdlistSet = [AdlistId(0)].into_iter().collect();
    let allow: AdlistSet = [AdlistId(1)].into_iter().collect();
    b.gravity(
        gravity(&[
            ("good.gravity.test", AdlistId(0)),
            ("anti.test", AdlistId(1)),
        ]),
        block,
        allow,
    );
    let s = b.build().unwrap();
    let table = [
        // Regex allow beats exact deny and gravity (step 2).
        (
            "good.denied.test",
            Decision::Forward(ForwardReason::RegexAllow(0)),
        ),
        (
            "good.gravity.test",
            Decision::Forward(ForwardReason::RegexAllow(0)),
        ),
        // Antigravity beats regex deny (step 5 before step 7).
        ("anti.test", Decision::Forward(ForwardReason::Antigravity)),
        // Regex deny is the last step.
        ("other.test", Decision::Block(BlockReason::RegexDeny(0))),
        ("other.example", Decision::Forward(ForwardReason::NotListed)),
    ];
    for (name, want) in table {
        assert_eq!(decide(&s, name), want, "{name}");
    }
}

#[test]
fn unsupported_patterns_are_rejected_with_the_entry() {
    let mut b = PolicyBuilder::new();
    assert!(matches!(
        b.deny_regex("(ads"),
        Err(PolicyError::BadRegex { entry, .. }) if entry == "(ads"
    ));
    assert!(matches!(
        b.deny_regex(r"^(a+)\1$"),
        Err(PolicyError::BackReference { entry }) if entry == r"^(a+)\1$"
    ));
    let err = b.deny_regex("^ads;querytype=A").unwrap_err();
    assert!(matches!(&err, PolicyError::RegexOption { entry } if entry == "^ads;querytype=A"));
    assert!(err.to_string().contains("M4"));
    assert!(matches!(
        b.allow_regex("x;invert"),
        Err(PolicyError::RegexOption { .. })
    ));
}

#[test]
fn list_limits_are_enforced() {
    let mut b = PolicyBuilder::new();
    for i in 0..1_001 {
        b.deny_regex(&format!("^n{i}$")).unwrap();
    }
    assert_eq!(
        b.build().unwrap_err(),
        PolicyError::TooManyRegexes {
            list: "deny",
            count: 1_001
        }
    );
    // Each pattern fits the limit alone; together they don't.
    let mut b = PolicyBuilder::new();
    for i in 0..10 {
        b.allow_regex(&format!(r"^\w{{100}}{i}")).unwrap();
    }
    assert_eq!(
        b.build().unwrap_err(),
        PolicyError::RegexTooBig { list: "allow" }
    );
}

/// Widely used community regexes (Pi-hole docs, mmotti/pihole-regex), with names they must
/// and must not match.
#[test]
fn community_regexes_compile_and_match() {
    let corpus: [(&str, &[&str], &[&str]); 8] = [
        (
            r"^ad([sxv]?[0-9]*|system)[_.-]([^.[:space:]]+\.){1,}|[_.-]ad([sxv]?[0-9]*|system)[_.-]",
            &[
                "ads.example.com",
                "adserver.x.ad2.example.com",
                "www.ads.example.com",
            ],
            &["adobe.com", "notads.example.com", "ads"],
        ),
        (
            r"^(.+[_.-])?adse?rv(er?|ice)?s?[0-9]*[_.-]",
            &["adserver.example.com", "x.adsrv1.example.com"],
            &["adservice"],
        ),
        (
            r"^(.+[_.-])?telemetry[_.-]",
            &["telemetry.microsoft.com", "v10.telemetry.example.com"],
            &["notelemetry.com"],
        ),
        (
            r"^adtrack(er|ing)?[0-9]*[_.-]",
            &["adtracker.example.com"],
            &["x.adtracker.example.com"],
        ),
        (
            r"^advert(s|is(ing|ements?))?[0-9]*[_.-]",
            &["advertising.example.com"],
            &["adverts"],
        ),
        (
            r"^analytics?[_.-]",
            &["analytics.google.com", "analytic-1.example.com"],
            &["myanalytics.com"],
        ),
        (
            r"^stat(s|istics)?[0-9]*[_.-]",
            &["stats.wp.com", "statistics.example.com"],
            &["status.example.com"],
        ),
        (
            r"(\.|^)doubleclick\.net$",
            &["doubleclick.net", "ad.doubleclick.net"],
            &["notdoubleclick.net"],
        ),
    ];
    for (pattern, hits, misses) in corpus {
        let s = deny_only(&[pattern]);
        for name in hits {
            assert!(
                matches!(decide(&s, name), Decision::Block(_)),
                "{pattern} should match {name}"
            );
        }
        for name in misses {
            assert!(
                matches!(decide(&s, name), Decision::Forward(_)),
                "{pattern} matched {name}"
            );
        }
    }
}
