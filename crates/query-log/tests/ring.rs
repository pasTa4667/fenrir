use fenrir_dns_server::Protocol;
use fenrir_dns_wire::NameBuf;
use fenrir_pipeline::{QueryEvent, QueryEventSink, Status};
use fenrir_policy::ForwardReason;
use fenrir_query_log::{Limits, Log};
#[test]
fn bounded_churn_pending_lifetime_and_closed_intake() {
    let limits = Limits {
        queue: 2,
        ring: 2,
        names: 3,
        name_bytes: 100,
        clients: 2,
        ..Limits::default()
    };
    let (sink, mut log) = Log::new(limits).unwrap();
    for i in 0..30 {
        let name = NameBuf::from_text(&format!("n{i}.test")).unwrap();
        for _ in 0..3 {
            sink.record(&QueryEvent {
                client: "127.0.0.1".parse().unwrap(),
                qname: &name,
                qtype: 1,
                protocol: Protocol::Udp,
                status: Status::Forwarded(ForwardReason::NotListed),
                rcode: 0,
                upstream: Some(0),
                duration: std::time::Duration::ZERO,
            });
        }
        log.drain();
        assert!(log.len() <= 2 && log.name_count() <= 3);
    }
    assert!(sink.dropped() > 0);
    assert_eq!(log.stats().total, 60);
    assert_eq!(log.stats().statuses[0], 60);
    let rows = log.take_pending();
    assert!(rows.len() <= limits.pending);
    assert!(
        rows.iter()
            .all(|r| r.domain.ends_with(".test") && r.client == "127.0.0.1")
    );
    drop(log);
    let before = sink.dropped();
    let name = NameBuf::from_text("closed.test").unwrap();
    sink.record(&QueryEvent {
        client: "127.0.0.1".parse().unwrap(),
        qname: &name,
        qtype: 1,
        protocol: Protocol::Udp,
        status: Status::Refused,
        rcode: 5,
        upstream: None,
        duration: std::time::Duration::ZERO,
    });
    assert_eq!(sink.dropped(), before + 1);
    assert!(
        Log::new(Limits {
            queue: 0,
            ..Limits::default()
        })
        .is_err()
    );
}
