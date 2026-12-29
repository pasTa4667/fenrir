use fenrir_store::{Database, HistoryRow, Writer, read_history, search_history};
use std::time::{Duration, Instant};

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

#[test]
fn search_filters_newest_first_and_stops_at_its_limits() {
    let dir = std::env::temp_dir().join(format!("fenrir-search-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let row = |i: i64| HistoryRow {
        at_ms: i,
        client: "127.0.0.1".into(),
        domain: format!("n{i}.test"),
        qtype: 1,
        status: 0,
        rcode: 0,
        upstream: None,
        duration_us: 1,
        protocol: 0,
    };
    let mut db = Database::open(&dir).unwrap();
    db.history_batch(&(0..100).map(row).collect::<Vec<_>>(), 0)
        .unwrap();
    let reader = Database::reader(&dir, true).unwrap();
    let later = Instant::now() + Duration::from_secs(60);
    let search = |since, until, limit, deadline, end: &str| {
        let matches = |r: &HistoryRow| r.domain.ends_with(end);
        let found = search_history(&reader, since, until, limit, deadline, matches);
        let (rows, complete) = found.unwrap();
        (rows.iter().map(|r| r.at_ms).collect::<Vec<_>>(), complete)
    };
    assert_eq!(
        search(20, 45, 10, later, "5.test"),
        (vec![45, 35, 25], true)
    );
    assert_eq!(search(0, 99, 2, later, ""), (vec![99, 98], true));
    assert_eq!(search(200, 300, 2, later, ""), (vec![], true));
    assert_eq!(search(0, 99, 2, Instant::now(), ""), (vec![], false));
    // The walk uses the time index; a sort would read the whole window before the first row.
    let plan: String = reader
        .query_row(
            "EXPLAIN QUERY PLAN SELECT * FROM queries WHERE at_ms BETWEEN 1 AND 2 ORDER BY at_ms DESC,id DESC",
            [],
            |r| r.get(3),
        )
        .unwrap();
    assert!(plan.contains("USING INDEX queries_time"), "{plan}");
    std::fs::remove_dir_all(dir).unwrap();
}
