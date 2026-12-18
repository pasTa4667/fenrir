use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, BlocklistBuilder, EntryKind};
use fenrir_dns_wire::NameBuf;
use fenrir_policy::{BlockReason, ClientGroups, Decision, PolicyBuilder};
use std::sync::Arc;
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
