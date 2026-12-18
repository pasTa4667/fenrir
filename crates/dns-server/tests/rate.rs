use fenrir_dns_server::{RateLimit, RateOptions};
use std::time::{Duration, Instant};
#[test]
fn threshold_full_window_recovery_and_saturation() {
    let start = Instant::now();
    let a = "192.0.2.1".parse().unwrap();
    let b = "192.0.2.2".parse().unwrap();
    let mut rate = RateLimit::new(RateOptions {
        count: 2,
        interval: Duration::from_secs(10),
        clients: 1,
    })
    .unwrap();
    assert!(rate.allow(a, start));
    assert!(rate.allow(a, start));
    assert!(!rate.allow(a, start));
    assert!(!rate.allow(b, start));
    assert!(!rate.allow(a, start + Duration::from_secs(10)));
    assert!(rate.allow(a, start + Duration::from_secs(20)));
    assert!(rate.allow(b, start + Duration::from_secs(40)));
    assert!(
        RateLimit::new(RateOptions {
            interval: Duration::ZERO,
            ..RateOptions::default()
        })
        .is_err()
    );
}
