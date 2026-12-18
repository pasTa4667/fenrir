use fenrir_blocklist::{AdlistId, Blocklist};
use fenrir_gravity::{Candidate, compile};
use fenrir_store::Adlist;
#[tokio::test]
async fn stable_ids_atomic_promotion_and_retained_old_readers() {
    let dir = std::env::temp_dir().join(format!("fenrir-candidate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = Adlist {
        id: 91,
        source: "test".into(),
        allow: false,
        groups: 1,
        enabled: true,
    };
    let first = compile(vec![(source.clone(), "old.test".into())], dir.clone())
        .await
        .unwrap();
    let old = first.blocklist();
    first.publish(&dir.join("gravity.bin")).unwrap();
    let next = compile(vec![(source.clone(), "||new.test^".into())], dir.clone())
        .await
        .unwrap();
    assert!(next.blocklist().lookup("x.new.test").contains(AdlistId(91)));
    next.publish(&dir.join("gravity.bin")).unwrap();
    assert!(old.lookup("old.test").contains(AdlistId(91)));
    assert!(
        !Blocklist::open(&dir.join("gravity.bin"))
            .unwrap()
            .lookup("new.test")
            .is_empty()
    );
    assert!(
        compile(vec![(source.clone(), "<html>oops".into())], dir.clone())
            .await
            .is_err()
    );
    assert!(old.lookup("old.test").contains(AdlistId(91)));
    assert!(
        compile(
            vec![(source.clone(), "a.test".into()), (source, "b.test".into())],
            dir.clone()
        )
        .await
        .is_err()
    );
    let _: Option<Candidate> = None;
    std::fs::remove_dir_all(dir).unwrap();
}
