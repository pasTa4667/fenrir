use fenrir_dns_wire::NameBuf;
use fenrir_policy::PolicyBuilder;
#[test]
fn local_chains_nodata_and_invalid_config() {
    let mut b = PolicyBuilder::new();
    b.local("host.test", 1, "192.0.2.1", 30).unwrap();
    b.local("alias.test", 5, "host.test", 60).unwrap();
    b.local("1.2.0.192.in-addr.arpa", 12, "host.test", 30)
        .unwrap();
    let s = b.build().unwrap();
    assert_eq!(
        s.local(&NameBuf::from_text("alias.test").unwrap(), 1)
            .unwrap()
            .len(),
        2
    );
    assert!(
        s.local(&NameBuf::from_text("host.test").unwrap(), 28)
            .unwrap()
            .is_empty()
    );
    assert!(
        s.local(&NameBuf::from_text("unknown.test").unwrap(), 1)
            .is_none()
    );
    assert!(b.local("invalid", 28, "192.0.2.1", 30).is_err());
    let mut b = PolicyBuilder::new();
    b.local("a.test", 5, "b.test", 60).unwrap();
    b.local("b.test", 5, "a.test", 60).unwrap();
    assert!(b.build().is_err());
    let mut b = PolicyBuilder::new();
    b.local("a.test", 5, "missing.test", 60).unwrap();
    assert!(b.build().is_err());
}
