use fenrir_dns_server::Protocol;
use fenrir_dns_wire::NameBuf;
use fenrir_pipeline::{QueryEvent, QueryEventSink, Status};
use fenrir_query_log::{Limits, Log};
use fenrir_store::{Database, Writer, read_history};
#[tokio::test]
async fn final_drain_is_durable_and_failed_writer_is_reported() {
    let dir = std::env::temp_dir().join(format!("fenrir-log-flush-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let writer = Writer::open(&dir, 2).unwrap();
    let handle = writer.handle();
    let (sink, log) = Log::new(Limits {
        pending: 1,
        ..Limits::default()
    })
    .unwrap();
    let name = NameBuf::from_text("history.test").unwrap();
    let event = QueryEvent {
        client: "127.0.0.1".parse().unwrap(),
        qname: &name,
        qtype: 1,
        protocol: Protocol::Tcp,
        status: Status::Refused,
        rcode: 5,
        upstream: None,
        duration: std::time::Duration::ZERO,
    };
    sink.record(&event);
    sink.record(&event);
    let stats = log
        .run(
            handle.clone(),
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(30 * 86400),
            tokio::sync::mpsc::channel(1).1,
            async {},
        )
        .await
        .unwrap();
    assert_eq!(stats.total, 2);
    assert_eq!(stats.persistence_dropped, 1);
    let rows = read_history(&Database::reader(&dir, true).unwrap(), 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].domain, "history.test");
    assert_eq!(rows[0].status, 9);
    tokio::task::spawn_blocking(move || writer.shutdown())
        .await
        .unwrap()
        .unwrap();
    let (_, log) = Log::new(Limits::default()).unwrap();
    assert!(
        log.run(
            handle,
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(1),
            tokio::sync::mpsc::channel(1).1,
            async {}
        )
        .await
        .is_err()
    );
    std::fs::remove_dir_all(dir).unwrap();
}
