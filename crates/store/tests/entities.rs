use fenrir_store::{Adlist, Database, Group, Managed};

#[test]
fn managed_state_roundtrip_seed_and_rollback() {
    let path = std::env::temp_dir().join(format!("fenrir-entities-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    let mut db = Database::open(&path).unwrap();
    let mut state = Managed::default();
    state.groups.push(Group {
        id: 1,
        name: "kids".into(),
        enabled: true,
    });
    state.adlists.push(Adlist {
        id: 5,
        source: "https://example.test/hosts".into(),
        allow: false,
        groups: 2,
        enabled: true,
    });
    assert!(db.replace(&state, true).unwrap());
    assert_eq!(db.load().unwrap(), state);
    assert!(!db.replace(&Managed::default(), true).unwrap());
    assert_eq!(db.load().unwrap(), state);
    let mut bad = state.clone();
    bad.adlists[0].groups = 4;
    assert!(db.replace(&bad, false).is_err());
    assert_eq!(db.load().unwrap(), state);
    bad = state.clone();
    bad.groups.push(bad.groups[1].clone());
    assert!(db.replace(&bad, false).is_err());
    assert_eq!(db.load().unwrap(), state);
    drop(db);
    assert_eq!(Database::open(&path).unwrap().load().unwrap(), state);
    std::fs::remove_dir_all(path).unwrap();
}
