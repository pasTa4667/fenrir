use fenrir_store::{Managed, Writer};

#[tokio::test]
async fn writer_seeds_acks_and_drains_without_runtime_sql() {
    let dir = std::env::temp_dir().join(format!("fenrir-writer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let writer = Writer::open(&dir, 2).unwrap();
    let pending = writer.replace(Managed::default(), true).unwrap();
    assert!(pending.await.unwrap().unwrap());
    assert!(
        !writer
            .replace(Managed::default(), true)
            .unwrap()
            .await
            .unwrap()
            .unwrap()
    );
    writer.shutdown().unwrap();
    assert_eq!(
        fenrir_store::read_managed(&fenrir_store::Database::reader(&dir, false).unwrap()).unwrap(),
        Managed::default()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rejects_empty_capacity_and_propagates_startup_failure() {
    let path = std::env::temp_dir().join(format!("fenrir-writer-bad-{}", std::process::id()));
    assert!(Writer::open(&path, 0).is_err());
    assert!(Writer::open(std::path::Path::new("/dev/null/child"), 1).is_err());
}
