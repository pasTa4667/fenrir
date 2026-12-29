//! Per-upstream health: a smoothed round-trip time and a failure backoff (SPEC-upstream §6).
//!
//! The timeout adapts to each server like TCP's retransmission timer (RFC 6298 §2): a
//! smoothed RTT and its variation, from successful attempts. An upstream that fails three
//! times in a row is skipped for a while (5 s, doubling up to 60 s), then one query may try
//! it again. Nothing runs on a timer: state changes only when a query uses the upstream.

use std::cell::Cell;
use std::time::Duration;

use tokio::time::Instant;

use crate::UpstreamError;

/// Consecutive failures that make an upstream unhealthy.
const UNHEALTHY_AFTER: u32 = 3;
/// First backoff once unhealthy, and its cap.
const INITIAL_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// Bounds of the adaptive attempt timeout.
const MIN_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Health of one upstream, on the runtime thread.
#[derive(Debug)]
pub(crate) struct Health {
    /// Smoothed RTT; `None` until the first success.
    srtt: Cell<Option<Duration>>,
    rttvar: Cell<Duration>,
    failures: Cell<u32>,
    /// While unhealthy: not before this.
    retry_at: Cell<Option<Instant>>,
    /// The next backoff once (still) unhealthy.
    backoff: Cell<Duration>,
    /// Why the last attempt failed; `None` after an answer.
    pub(crate) error: Cell<Option<UpstreamError>>,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            srtt: Cell::new(None),
            rttvar: Cell::new(Duration::ZERO),
            failures: Cell::new(0),
            retry_at: Cell::new(None),
            backoff: Cell::new(INITIAL_BACKOFF),
            error: Cell::new(None),
        }
    }
}

impl Health {
    /// The smoothed RTT, if there has been a success.
    pub(crate) fn srtt(&self) -> Option<Duration> {
        self.srtt.get()
    }

    /// The timeout for the next attempt: `srtt + 4·rttvar`, doubled for each consecutive
    /// failure (RFC 6298 §5.5, so a server that got slower is reached again), within
    /// 200 ms..1.5 s; `initial` before the first sample.
    pub(crate) fn timeout(&self, initial: Duration) -> Duration {
        match self.srtt.get() {
            None => initial,
            Some(srtt) => {
                let rto = (srtt + 4 * self.rttvar.get()).clamp(MIN_TIMEOUT, MAX_TIMEOUT);
                (rto * (1 << self.failures.get().min(3))).min(MAX_TIMEOUT)
            }
        }
    }

    /// Healthy, or unhealthy with its backoff over.
    pub(crate) fn available(&self, now: Instant) -> bool {
        self.failures.get() < UNHEALTHY_AFTER || self.retry_at.get().is_none_or(|t| t <= now)
    }

    /// When an unhealthy upstream may be tried again; `None` if healthy.
    pub(crate) fn retry_at(&self) -> Option<Instant> {
        (self.failures.get() >= UNHEALTHY_AFTER)
            .then(|| self.retry_at.get())
            .flatten()
    }

    /// An unhealthy upstream is about to be tried: keep other queries away until it answers.
    pub(crate) fn claim(&self, now: Instant) {
        if self.failures.get() >= UNHEALTHY_AFTER {
            self.retry_at.set(Some(now + self.backoff.get()));
        }
    }

    /// A successful attempt that took `rtt` (RFC 6298 §2: α = 1/8, β = 1/4).
    pub(crate) fn success(&self, rtt: Duration) {
        let (srtt, rttvar) = match self.srtt.get() {
            None => (rtt, rtt / 2),
            Some(srtt) => {
                let rttvar = self.rttvar.get() * 3 / 4 + srtt.abs_diff(rtt) / 4;
                (srtt * 7 / 8 + rtt / 8, rttvar)
            }
        };
        self.srtt.set(Some(srtt));
        self.rttvar.set(rttvar);
        self.failures.set(0);
        self.retry_at.set(None);
        self.backoff.set(INITIAL_BACKOFF);
        self.error.set(None);
    }

    /// A failed attempt: timeout, I/O error, or a REFUSED/NOTIMP/FORMERR reply.
    pub(crate) fn failure(&self, now: Instant) {
        let failures = self.failures.get().saturating_add(1);
        self.failures.set(failures);
        if failures >= UNHEALTHY_AFTER {
            let backoff = self.backoff.get();
            self.retry_at.set(Some(now + backoff));
            self.backoff.set((backoff * 2).min(MAX_BACKOFF));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn health_rtt_smoothing_and_timeout() {
        let h = Health::default();
        assert_eq!(h.timeout(Duration::from_secs(1)), Duration::from_secs(1));
        h.success(100 * MS);
        // First sample: srtt = r, rttvar = r/2 → 100 + 4·50 = 300 ms.
        assert_eq!(h.srtt(), Some(100 * MS));
        assert_eq!(h.timeout(Duration::from_secs(1)), 300 * MS);
        h.success(20 * MS);
        // rttvar = 3/4·50 + 1/4·80 = 57.5; srtt = 7/8·100 + 1/8·20 = 90.
        assert_eq!(h.srtt(), Some(90 * MS));
        assert_eq!(
            h.timeout(Duration::ZERO),
            90 * MS + 4 * Duration::from_micros(57_500)
        );
        // Clamped at both ends.
        let fast = Health::default();
        fast.success(MS);
        assert_eq!(fast.timeout(Duration::ZERO), 200 * MS);
        let slow = Health::default();
        slow.success(Duration::from_secs(2));
        assert_eq!(slow.timeout(Duration::ZERO), 1_500 * MS);
        // Each consecutive failure doubles it (×8 at most), still within the bounds.
        let t0 = Instant::now();
        let h = Health::default();
        h.success(100 * MS); // 300 ms
        for expected in [600, 1_200, 1_500, 1_500] {
            h.failure(t0);
            assert_eq!(h.timeout(Duration::ZERO), expected * MS);
        }
        h.success(100 * MS);
        assert!(h.timeout(Duration::ZERO) < 600 * MS, "reset by a success");
        // The doubling starts from the clamped value: 200 ms → 400 ms.
        let fast = Health::default();
        fast.success(MS);
        fast.failure(t0);
        assert_eq!(fast.timeout(Duration::ZERO), 400 * MS);
    }

    #[test]
    fn health_backoff_after_3_failures_doubling_to_60_s() {
        let h = Health::default();
        let t0 = Instant::now();
        h.failure(t0);
        h.failure(t0);
        assert!(
            h.available(t0) && h.retry_at().is_none(),
            "2 failures: still healthy"
        );
        h.failure(t0);
        assert!(!h.available(t0));
        assert_eq!(h.retry_at(), Some(t0 + Duration::from_secs(5)));
        assert!(h.available(t0 + Duration::from_secs(5)));
        // Each further failure doubles the backoff, up to 60 s.
        let mut now = t0;
        for expected in [10, 20, 40, 60, 60] {
            now += Duration::from_secs(100);
            h.failure(now);
            assert_eq!(h.retry_at(), Some(now + Duration::from_secs(expected)));
        }
        // A success resets everything.
        h.success(10 * MS);
        assert!(h.available(now) && h.retry_at().is_none());
        for _ in 0..3 {
            h.failure(now);
        }
        assert_eq!(h.retry_at(), Some(now + Duration::from_secs(5)));
    }

    #[test]
    fn health_claim_keeps_other_queries_away() {
        let h = Health::default();
        let t0 = Instant::now();
        for _ in 0..3 {
            h.failure(t0);
        }
        let due = t0 + Duration::from_secs(5);
        assert!(h.available(due));
        h.claim(due);
        assert!(!h.available(due), "a probe is in flight");
        // Claiming a healthy upstream changes nothing.
        let healthy = Health::default();
        healthy.claim(t0);
        assert!(healthy.available(t0));
    }
}
