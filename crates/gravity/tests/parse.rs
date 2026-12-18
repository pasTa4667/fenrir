use fenrir_blocklist::EntryKind;
use fenrir_gravity::{normalize, parse};

#[test]
fn hosts_plain_abp_idna_and_rejections() {
    let list = parse("# comment\n0.0.0.0 Ads.TEST münich.test localhost # x\n||tracker.test^\nads.test\n||bad.test^$third-party\n@@||wrong.test^\n", false).unwrap();
    assert_eq!(list.entries.len(), 3);
    assert_eq!(list.invalid, 2);
    assert!(
        list.entries
            .contains(&("ads.test".into(), EntryKind::Exact))
    );
    assert!(
        list.entries
            .contains(&("xn--mnich-kva.test".into(), EntryKind::Exact))
    );
    assert!(
        list.entries
            .contains(&("tracker.test".into(), EntryKind::Suffix))
    );
    assert_eq!(parse("@@||good.test^", true).unwrap().entries.len(), 1);
    assert!(parse("||bad.test^", true).is_err());
    assert!(parse("<html>error</html>", false).is_err());
    assert!(parse("# empty\n", false).unwrap().entries.is_empty());
    assert_eq!(normalize("MiXeD.TEST.").unwrap(), "mixed.test");
    for bad in [
        "",
        "a..test",
        ".test",
        "*.test",
        "http://a.test",
        "1.2.3.4",
        "a test",
        "bad\0.test",
    ] {
        assert!(normalize(bad).is_err(), "{bad:?}");
    }
    assert!(normalize(&format!("{}.test", "a".repeat(64))).is_err());
    assert!(parse(&"a".repeat(4097), false).is_err());
}
