use fenrir_store::{Database, HistoryRow, Writer, read_history};

#[tokio::test]
async fn batch_is_durable_prunes_strictly_and_rolls_back() {
    let dir = std::env::temp_dir().join(format!("fenrir-history-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let writer = Writer::open(&dir, 2).unwrap();
    let handle = writer.handle();
    let row = HistoryRow {
        at_ms: 100,
        client: "127.0.0.1".into(),
        domain: "a.test".into(),
        qtype: 1,
        status: 0,
        rcode: 0,
        upstream: Some(0),
        duration_us: 4,
        protocol: 0,
    };
    handle
        .history(vec![row.clone()], 100)
        .unwrap()
        .await
        .unwrap()
        .unwrap();
    let reader = Database::reader(&dir, true).unwrap();
    assert_eq!(
        read_history(&reader, 10).unwrap().as_slice(),
        std::slice::from_ref(&row)
    );
    let mut bad = row.clone();
    bad.rcode = 16;
    assert!(
        handle
            .history(vec![row.clone(), bad], 0)
            .unwrap()
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(read_history(&reader, 10).unwrap(), [row]);
    handle.history(vec![], 101).unwrap().await.unwrap().unwrap();
    assert!(read_history(&reader, 10).unwrap().is_empty());
    assert!(read_history(&reader, 0).is_err());
    writer.shutdown().unwrap();
    assert!(handle.history(vec![], 0).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
