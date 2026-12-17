//! Several upstreams: failover, health and selection (SPEC-upstream §6, §10 M1.22).
//!
//! The transports here are scripted and open no sockets, so the clock can be paused and
//! every timing is exact.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test-only crate: a panic is a failed test, as clippy.toml allows in #[test] fns"
)]

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use fenrir_dns_wire::{QueryKey, QueryView};
use fenrir_testkit::QueryBuilder;
use fenrir_upstream::{
    Forwarder, ForwarderOptions, Resolve, ResolveError, ResolveMeta, RouteId, Transport,
    UpstreamError,
};
use tokio::time::{Instant, advance, sleep, sleep_until};

#[derive(Clone, Copy)]
enum Mode {
    /// Answers after this round-trip time (or times out at the deadline if that's sooner).
    Answer(Duration),
    /// Fails at once, like an ICMP port unreachable.
    Refused,
    /// Never answers.
    Silent,
}

struct Scripted {
    mode: Rc<Cell<Mode>>,
    calls: Rc<Cell<u32>>,
}

impl Transport for Scripted {
    async fn exchange(
        &self,
        query: &mut [u8],
        _key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        self.calls.set(self.calls.get() + 1);
        match self.mode.get() {
            Mode::Answer(rtt) if Instant::now() + rtt <= deadline => {
                sleep(rtt).await;
                // The query itself with QR=1 is a valid empty NOERROR answer.
                resp.clear();
                resp.extend_from_slice(query);
                resp[2] |= 0x80;
                Ok(())
            }
            Mode::Refused => Err(UpstreamError::Io(std::io::ErrorKind::ConnectionRefused)),
            Mode::Answer(_) | Mode::Silent => {
                sleep_until(deadline).await;
                Err(UpstreamError::Timeout)
            }
        }
    }
}

struct Upstream {
    mode: Rc<Cell<Mode>>,
    calls: Rc<Cell<u32>>,
}

fn forwarder(modes: &[Mode]) -> (Forwarder<Scripted>, Vec<Upstream>) {
    let mut transports = Vec::new();
    let mut handles = Vec::new();
    for &mode in modes {
        let (mode, calls) = (Rc::new(Cell::new(mode)), Rc::new(Cell::new(0)));
        transports.push(Scripted {
            mode: Rc::clone(&mode),
            calls: Rc::clone(&calls),
        });
        handles.push(Upstream { mode, calls });
    }
    let f = Forwarder::new(transports, ForwarderOptions::default()).with_seed(7);
    (f, handles)
}

async fn resolve(f: &Forwarder<Scripted>) -> Result<ResolveMeta, ResolveError> {
    let q = QueryBuilder::new("example.com", 1).build();
    let key = QueryView::parse(&q).unwrap().key();
    f.resolve(&key, RouteId::DEFAULT, &mut Vec::new()).await
}

const MS: Duration = Duration::from_millis(1);

#[tokio::test(start_paused = true)]
async fn silent_upstream_fails_over_to_the_next() {
    for _ in 0..10 {
        let (f, up) = forwarder(&[Mode::Silent, Mode::Answer(10 * MS)]);
        let start = Instant::now();
        let meta = resolve(&f).await.unwrap();
        assert_eq!(meta.upstream, 1);
        // At most one 1 s attempt on the silent one first.
        let elapsed = start.elapsed();
        assert!(elapsed == 10 * MS || elapsed == 1_010 * MS, "{elapsed:?}");
        assert_eq!(up[1].calls.get(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn all_silent_time_out_at_the_total_deadline() {
    let (f, up) = forwarder(&[Mode::Silent, Mode::Silent, Mode::Silent]);
    let start = Instant::now();
    assert_eq!(resolve(&f).await, Err(ResolveError::Timeout));
    assert_eq!(start.elapsed(), Duration::from_secs(4));
    // Each upstream was tried before any was retried.
    let calls: Vec<u32> = up.iter().map(|u| u.calls.get()).collect();
    assert_eq!(calls.iter().sum::<u32>(), 4);
    assert!(calls.iter().all(|&c| c >= 1), "{calls:?}");
}

#[tokio::test(start_paused = true)]
async fn unhealthy_upstream_is_skipped_until_its_backoff_ends() {
    let (f, up) = forwarder(&[Mode::Refused, Mode::Answer(10 * MS)]);
    let bad = &up[0].calls;
    // Random selection reaches the refusing upstream three times sooner or later.
    for _ in 0..100 {
        if bad.get() == 3 {
            break;
        }
        assert_eq!(resolve(&f).await.unwrap().upstream, 1);
    }
    assert_eq!(bad.get(), 3);
    // Now unhealthy: skipped for 5 s.
    for _ in 0..30 {
        resolve(&f).await.unwrap();
    }
    assert_eq!(bad.get(), 3);
    advance(Duration::from_secs(5)).await;
    for _ in 0..30 {
        resolve(&f).await.unwrap();
    }
    assert_eq!(
        bad.get(),
        4,
        "tried once more after the backoff, by one query"
    );
    // It failed again: the backoff doubled to 10 s.
    advance(Duration::from_secs(5)).await;
    for _ in 0..30 {
        resolve(&f).await.unwrap();
    }
    assert_eq!(bad.get(), 4);
    advance(Duration::from_secs(5)).await;
    for _ in 0..30 {
        resolve(&f).await.unwrap();
    }
    assert_eq!(bad.get(), 5);
    // Once it works again, it's healthy at once.
    up[0].mode.set(Mode::Answer(10 * MS));
    advance(Duration::from_secs(20)).await;
    for _ in 0..30 {
        resolve(&f).await.unwrap();
    }
    assert!(bad.get() > 6, "healthy again: {}", bad.get());
}

#[tokio::test(start_paused = true)]
async fn selection_stays_within_50_ms_of_the_best() {
    let modes = [
        Mode::Answer(10 * MS),
        Mode::Answer(40 * MS),
        Mode::Answer(200 * MS),
    ];
    let (f, up) = forwarder(&modes);
    // Warm-up: every upstream gets an RTT sample (unknown counts as best).
    for _ in 0..30 {
        resolve(&f).await.unwrap();
    }
    assert!(up.iter().all(|u| u.calls.get() >= 1));
    let before: Vec<u32> = up.iter().map(|u| u.calls.get()).collect();
    for _ in 0..300 {
        resolve(&f).await.unwrap();
    }
    let used: Vec<u32> = up
        .iter()
        .zip(&before)
        .map(|(u, b)| u.calls.get() - b)
        .collect();
    assert_eq!(used[2], 0, "200 ms is outside the band: {used:?}");
    assert!(
        used[0] > 100 && used[1] > 100,
        "load is spread in the band: {used:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn timeout_adapts_to_the_rtt_and_backs_off() {
    let (f, up) = forwarder(&[Mode::Answer(10 * MS)]);
    resolve(&f).await.unwrap(); // srtt 10 ms → timeout 200 ms (the minimum)
    up[0].mode.set(Mode::Answer(300 * MS));
    let start = Instant::now();
    resolve(&f).await.unwrap();
    // 200 ms timeout, then 400 ms (doubled), in which the 300 ms answer arrives.
    assert_eq!(start.elapsed(), 500 * MS);
    assert_eq!(up[0].calls.get(), 3);
}
