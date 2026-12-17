//! `PolicySnapshot::decide`, step by step in D1 order (SPEC-policy §2, §7).

#![allow(
    clippy::unwrap_used,
    reason = "test-only crate: a panic is a failed test"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, BlocklistBuilder, EntryKind};
use fenrir_dns_wire::{NameBuf, TextNameError};
use fenrir_policy::{
    BlockReason, Decision, ForwardReason, PolicyBuilder, PolicyError, PolicySnapshot,
};

use BlockReason::{ExactDeny, Gravity};
use Decision::{Block, Forward};
use EntryKind::{Exact, Suffix};
use ForwardReason::{Antigravity, ExactAllow, NotListed};

/// Adlists 0 and 1 are blocklists, 2 is an allowlist subscription, 3 is neither (disabled).
const BLOCK_LIST: AdlistId = AdlistId(0);
const ALLOW_LIST: AdlistId = AdlistId(2);
const DISABLED_LIST: AdlistId = AdlistId(3);

fn gravity(entries: &[(&str, EntryKind, AdlistId)]) -> Arc<Blocklist> {
    let mut b = BlocklistBuilder::new();
    for &(name, kind, list) in entries {
        b.add(name, kind, list).unwrap();
    }
    Arc::new(Blocklist::from_bytes(b.build().unwrap()).unwrap())
}

/// The fixture every ordering test uses: each name is on the lists its name says.
fn snapshot() -> PolicySnapshot {
    let list = gravity(&[
        ("allowed.test", Exact, BLOCK_LIST),
        ("denied.test", Exact, ALLOW_LIST),
        ("anti.test", Exact, ALLOW_LIST),
        ("anti.test", Exact, AdlistId(1)),
        ("ads.test", Exact, BLOCK_LIST),
        ("tracker.test", Suffix, BLOCK_LIST),
        ("ok.tracker.test", Suffix, ALLOW_LIST),
        ("off.test", Exact, DISABLED_LIST),
    ]);
    let block: AdlistSet = [AdlistId(0), AdlistId(1)].into_iter().collect();
    let allow: AdlistSet = [ALLOW_LIST].into_iter().collect();
    let mut b = PolicyBuilder::new();
    b.allow_exact("Allowed.Test.").unwrap();
    b.deny_exact("allowed.test").unwrap();
    b.deny_exact("denied.test").unwrap();
    b.gravity(list, block, allow);
    b.build().unwrap()
}

fn decide(s: &PolicySnapshot, name: &str) -> Decision {
    let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    s.decide(client, &NameBuf::from_text(name).unwrap(), 1)
}

#[test]
fn each_step_in_order() {
    let s = snapshot();
    let table = [
        // Exact allow beats exact deny and gravity.
        ("allowed.test", Forward(ExactAllow)),
        // Exact deny beats antigravity.
        ("denied.test", Block(ExactDeny)),
        // Antigravity beats gravity.
        ("anti.test", Forward(Antigravity)),
        ("ads.test", Block(Gravity)),
        // `||tracker.test^` blocks the domain and its subdomains…
        ("tracker.test", Block(Gravity)),
        ("a.b.tracker.test", Block(Gravity)),
        // …and `@@||ok.tracker.test^` allows that subtree back.
        ("ok.tracker.test", Forward(Antigravity)),
        ("x.ok.tracker.test", Forward(Antigravity)),
        // An exact entry doesn't cover subdomains.
        ("x.ads.test", Forward(NotListed)),
        // An adlist in neither mask (disabled) doesn't count.
        ("off.test", Forward(NotListed)),
        ("example.com", Forward(NotListed)),
    ];
    for (name, want) in table {
        assert_eq!(decide(&s, name), want, "{name}");
    }
}

#[test]
fn without_gravity_only_the_exact_lists_apply() {
    let mut b = PolicyBuilder::new();
    b.deny_exact("ads.test").unwrap();
    let s = b.build().unwrap();
    assert_eq!(decide(&s, "ads.test"), Block(ExactDeny));
    assert_eq!(decide(&s, "tracker.test"), Forward(NotListed));
    let empty = PolicyBuilder::new().build().unwrap();
    assert_eq!(decide(&empty, "ads.test"), Forward(NotListed));
}

#[test]
fn invalid_names_are_rejected_with_the_entry() {
    let mut b = PolicyBuilder::new();
    let err = b.deny_exact("bad..name").unwrap_err();
    assert_eq!(
        err,
        PolicyError::BadDomain {
            entry: "bad..name".into(),
            reason: TextNameError::EmptyLabel
        }
    );
    assert!(err.to_string().contains("bad..name"));
    assert!(matches!(
        b.allow_exact(""),
        Err(PolicyError::BadDomain { .. })
    ));
}

#[test]
fn reasons_name_their_ede_text() {
    assert_eq!(ExactDeny.ede_text(), "denylist");
    assert_eq!(Gravity.ede_text(), "gravity");
}

#[test]
fn snapshots_can_be_shared_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PolicySnapshot>();
}
