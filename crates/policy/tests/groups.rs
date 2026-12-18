use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, BlocklistBuilder, EntryKind};
use fenrir_dns_wire::NameBuf;
use fenrir_policy::{BlockReason, ClientGroups, Decision, PolicyBuilder};
use std::sync::Arc;
#[test]
fn manual_exact_and_regex_rules_are_scoped_without_changing_precedence() {
    let mut groups = ClientGroups::new(3);
    groups.client("10.0.0.1", 2).unwrap();
    let mut b = PolicyBuilder::new();
    b.client_groups(groups);
    b.manual(1, "ads.test", 1).unwrap();
    b.manual(2, "^ads", 2).unwrap();
    b.manual(3, "tracker", 2).unwrap();
    let s = b.build().unwrap();
    let name = NameBuf::from_text("ads.test").unwrap();
    assert_eq!(
        s.decide("192.0.2.1".parse().unwrap(), &name, 1),
        Decision::Block(BlockReason::ExactDeny)
    );
    assert!(matches!(
        s.decide("10.0.0.1".parse().unwrap(), &name, 1),
        Decision::Forward(_)
    ));
    let name = NameBuf::from_text("tracker.test").unwrap();
    assert!(matches!(
        s.decide("10.0.0.1".parse().unwrap(), &name, 1),
        Decision::Block(BlockReason::RegexDeny(_))
    ));
    assert!(matches!(
        s.decide("192.0.2.1".parse().unwrap(), &name, 1),
        Decision::Forward(_)
    ));
}
#[test]
fn most_specific_client_and_adlist_groups() {
    let mut groups = ClientGroups::new(3);
    groups.client("10.0.0.0/8", 2).unwrap();
    groups.client("10.0.0.1", 1).unwrap();
    assert!(groups.client("10.1.2.3/8", 1).is_err());
    groups.adlist(AdlistId(9), 2).unwrap();
    let mut list = BlocklistBuilder::new();
    list.add("ads.test", EntryKind::Exact, AdlistId(9)).unwrap();
    let mut builder = PolicyBuilder::new();
    builder
        .gravity(
            Arc::new(Blocklist::from_bytes(list.build().unwrap()).unwrap()),
            [AdlistId(9)].into_iter().collect(),
            AdlistSet::EMPTY,
        )
        .client_groups(groups);
    let snapshot = builder.build().unwrap();
    let name = NameBuf::from_text("ads.test").unwrap();
    assert_eq!(
        snapshot.decide("10.0.0.2".parse().unwrap(), &name, 1),
        Decision::Block(BlockReason::Gravity)
    );
    assert!(matches!(
        snapshot.decide("10.0.0.1".parse().unwrap(), &name, 1),
        Decision::Forward(_)
    ));
    assert!(matches!(
        snapshot.decide("192.0.2.1".parse().unwrap(), &name, 1),
        Decision::Forward(_)
    ));
}
