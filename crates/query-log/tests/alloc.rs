use fenrir_dns_server::Protocol;
use fenrir_dns_wire::NameBuf;
use fenrir_pipeline::{QueryEvent, QueryEventSink, Status};
use fenrir_query_log::{Limits, Log};
use fenrir_testkit::{CountingAllocator, allocations_during};
#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator;
#[test]
fn intake_wrap_and_drop_make_zero_allocations() {
    let (sink, mut log) = Log::new(Limits {
        queue: 2,
        ring: 2,
        pending: 2,
        ..Limits::default()
    })
    .unwrap();
    let name = NameBuf::from_text("example.test").unwrap();
    let event = QueryEvent {
        client: "127.0.0.1".parse().unwrap(),
        qname: &name,
        qtype: 1,
        protocol: Protocol::Udp,
        status: Status::Refused,
        rcode: 5,
        upstream: None,
        duration: std::time::Duration::ZERO,
    };
    for _ in 0..100 {
        let (_, count) = allocations_during(|| {
            for _ in 0..3 {
                sink.record(&event);
            }
        });
        assert_eq!(count, 0);
        log.drain();
        log.take_pending();
    }
    assert_eq!(sink.dropped(), 100);
}
