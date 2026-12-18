//! Source-IP fixed windows with bounded fail-closed admission (SPEC-rate-limit).
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};
/// Rate-limit settings, shared across every listener/transport of one Server.
#[derive(Clone, Copy, Debug)]
pub struct RateOptions {
    /// Queries allowed in a window; 0 explicitly disables limiting.
    pub count: u32,
    /// Window length (nonzero).
    pub interval: Duration,
    /// Maximum remembered active client IPs.
    pub clients: usize,
}
impl Default for RateOptions {
    fn default() -> Self {
        Self {
            count: 1000,
            interval: Duration::from_secs(60),
            clients: 4096,
        }
    }
}
struct Bucket {
    start: Instant,
    count: u32,
    limited: bool,
}
/// Runtime-local pure limiter; the caller injects monotonic time.
pub struct RateLimit {
    options: RateOptions,
    buckets: HashMap<IpAddr, Bucket>,
}
impl RateLimit {
    /// Reject invalid limits before allocating client state.
    pub fn new(options: RateOptions) -> Result<Self, &'static str> {
        if options.interval.is_zero() || !(1..=1_000_000).contains(&options.clients) {
            return Err("invalid rate-limit options");
        }
        Ok(Self {
            options,
            buckets: HashMap::with_capacity(options.clients),
        })
    }
    /// Count a request; false means send REFUSED without calling/logging the handler.
    pub fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let o = self.options;
        if o.count == 0 {
            return true;
        }
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= o.clients {
            self.buckets.retain(|_, b| {
                now.saturating_duration_since(b.start) < o.interval.saturating_mul(2)
            });
            if self.buckets.len() >= o.clients {
                return false;
            }
        }
        let b = self.buckets.entry(ip).or_insert(Bucket {
            start: now,
            count: 0,
            limited: false,
        });
        let elapsed = now.saturating_duration_since(b.start);
        if elapsed >= o.interval {
            b.limited = b.limited && b.count > o.count && elapsed < o.interval.saturating_mul(2);
            // Preserve fixed-window boundaries, even when the first request arrives late.
            let remainder = Duration::from_nanos(
                u64::try_from(elapsed.as_nanos() % o.interval.as_nanos()).unwrap_or(0),
            );
            b.start = now.checked_sub(remainder).unwrap_or(now);
            b.count = 0;
        }
        b.count = b.count.saturating_add(1);
        b.limited |= b.count > o.count;
        !b.limited
    }
}
