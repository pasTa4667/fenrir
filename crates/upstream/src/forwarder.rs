//! The forwarder: asks configured upstreams until one answers (SPEC-upstream §5).
//!
//! One query is built from the key, then sent in *attempts*: each attempt goes to one
//! upstream with its own deadline, socket, source port and ID (RFC 5452). An upstream that
//! fails fast (I/O error, or REFUSED/NOTIMP/FORMERR) is not asked again for this query, so a
//! refusing server can't cause a tight loop; one that timed out may be asked again. The total
//! deadline bounds the whole thing, so the client hears SERVFAIL before its own retry.
//!
//! Which upstream: each one's health (`health.rs`) gives an adaptive timeout and a backoff
//! after repeated failures. Among healthy upstreams not yet tried, the choice is random
//! among those within 50 ms of the fastest, which spreads load and keeps every RTT fresh.

use std::cell::{Cell, RefCell};
use std::time::Duration;

use fenrir_dns_wire::{Header, QueryKey, write_query};
use rand::SeedableRng;
use rand::rngs::SmallRng;
use rand::seq::IteratorRandom;
use tokio::time::Instant;
use tracing::{trace, warn};

use crate::health::Health;
use crate::{Resolve, ResolveError, ResolveMeta, RouteId, Transport, UpstreamError};

/// At most this many upstreams; [`ResolveMeta::upstream`] is a `u8` index.
const MAX_UPSTREAMS: usize = 255;
/// RCODEs that mean "this server won't answer this", not "this is the answer"
/// (RFC 1035 §4.1.1): FORMERR, NOTIMP, REFUSED. SERVFAIL and NXDOMAIN are answers.
const FAIL_OVER_RCODES: [u8; 3] = [1, 4, 5];
/// Upstreams this much slower than the fastest are not chosen (SPEC-upstream §6).
const SELECTION_BAND: Duration = Duration::from_millis(50);

/// Forwarder limits. Defaults are in SPEC-upstream §5.
#[derive(Clone, Debug)]
pub struct ForwarderOptions {
    /// How long one attempt waits for its reply (default 1 s) until an upstream has an RTT
    /// sample; from then on its timeout adapts (SPEC-upstream §6).
    pub attempt_timeout: Duration,
    /// How long one `resolve` may take in total (default 4 s). Common stubs give up at 5 s.
    pub total_deadline: Duration,
    /// Upstream queries in flight at once (default 256); beyond it `resolve` returns
    /// [`ResolveError::Overloaded`] without sending. Bounds sockets and memory.
    pub max_outstanding: usize,
}

impl Default for ForwarderOptions {
    fn default() -> Self {
        Self {
            attempt_timeout: Duration::from_secs(1),
            total_deadline: Duration::from_secs(4),
            max_outstanding: 256,
        }
    }
}

/// Forwards queries to upstreams over transport `T` (ADR-005: the daemon passes one
/// concrete type, so there's no `dyn`).
#[derive(Debug)]
pub struct Forwarder<T> {
    upstreams: Vec<T>,
    health: Vec<Health>,
    options: ForwarderOptions,
    outstanding: Cell<usize>,
    /// Picks among equally good upstreams. Not security-relevant: IDs and ports come from
    /// the transports' CSPRNG.
    rng: RefCell<SmallRng>,
}

impl<T: Transport> Forwarder<T> {
    /// A forwarder over `upstreams`, in configuration order. Only the first 255 are used; with
    /// none, every query fails with [`ResolveError::AllFailed`]. The daemon's config check
    /// rejects both cases before this.
    pub fn new(mut upstreams: Vec<T>, options: ForwarderOptions) -> Self {
        upstreams.truncate(MAX_UPSTREAMS);
        let health = upstreams.iter().map(|_| Health::default()).collect();
        Self {
            upstreams,
            health,
            options,
            outstanding: Cell::new(0),
            rng: RefCell::new(rand::make_rng()),
        }
    }

    /// Makes the selection among equally good upstreams reproducible (tests).
    pub fn with_seed(self, seed: u64) -> Self {
        *self.rng.borrow_mut() = SmallRng::seed_from_u64(seed);
        self
    }

    /// The upstreams, in configuration order.
    pub fn upstreams(&self) -> &[T] {
        &self.upstreams
    }

    /// In configuration order: each upstream's smoothed RTT, whether it's in use now, and why its
    /// last attempt failed, if it did.
    pub fn health(&self) -> impl Iterator<Item = (Option<Duration>, bool, Option<UpstreamError>)> {
        let now = Instant::now();
        let health = self.health.iter();
        health.map(move |h| (h.srtt(), h.available(now), h.error.get()))
    }

    /// The next upstream to try (SPEC-upstream §6), or `None` if every one failed fast.
    ///
    /// Candidates are the upstreams not failed in this query and not yet tried in this round
    /// (a new round starts when all were tried). Among the healthy ones, a random one within
    /// 50 ms of the best smoothed RTT (unknown counts as best); if none is healthy, the one
    /// whose backoff ends first: never refuse to try.
    fn pick(&self, now: Instant, tried: &mut Set, failed: &Set) -> Option<u8> {
        let pool = || {
            (0..self.upstreams.len())
                .filter_map(|i| u8::try_from(i).ok())
                .filter(|&i| !failed.contains(i))
        };
        pool().next()?;
        if pool().all(|i| tried.contains(i)) {
            *tried = Set::default();
        }
        let fresh = || pool().filter(|&i| !tried.contains(i));
        let health = |i: u8| self.health.get(usize::from(i));
        let srtt = |i: u8| health(i).and_then(Health::srtt).unwrap_or_default();
        let healthy = || fresh().filter(|&i| health(i).is_some_and(|h| h.available(now)));
        let index = match healthy().map(srtt).min() {
            Some(best) => {
                let in_band = healthy().filter(|&i| srtt(i) <= best + SELECTION_BAND);
                in_band.choose(&mut *self.rng.borrow_mut())
            }
            None => fresh().min_by_key(|&i| health(i).and_then(Health::retry_at)),
        }?;
        tried.insert(index);
        if let Some(h) = health(index) {
            h.claim(now);
        }
        Some(index)
    }
}

impl<T: Transport> Resolve for Forwarder<T> {
    async fn resolve(
        &self,
        key: &QueryKey,
        _route: RouteId, // one route until conditional forwarding (M4)
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        out.clear();
        let Some(_slot) = Slot::acquire(&self.outstanding, self.options.max_outstanding) else {
            return Err(ResolveError::Overloaded);
        };
        let mut query = Vec::new();
        write_query(key, &mut query);
        let total = Instant::now() + self.options.total_deadline;
        let (mut tried, mut failed) = (Set::default(), Set::default());
        loop {
            let now = Instant::now();
            if now >= total {
                return Err(ResolveError::Timeout);
            }
            let Some(index) = self.pick(now, &mut tried, &failed) else {
                return Err(ResolveError::AllFailed);
            };
            let (Some(upstream), Some(health)) = (
                self.upstreams.get(usize::from(index)),
                self.health.get(usize::from(index)),
            ) else {
                return Err(ResolveError::AllFailed);
            };
            let attempt_end = now + health.timeout(self.options.attempt_timeout);
            let deadline = attempt_end.min(total);
            let result = upstream.exchange(&mut query, key, deadline, out).await;
            let end = Instant::now();
            if let Err(error) = result
                && health.error.replace(Some(error)) != Some(error)
                && matches!(error, UpstreamError::Tls(_))
            {
                // Once, not for every query: nothing but a human can fix this.
                warn!(upstream = index, %error, "no encrypted connection to the upstream");
            }
            match result {
                Ok(()) if refuses(out) => {
                    trace!(upstream = index, "upstream refused, failing over");
                    out.clear();
                    failed.insert(index);
                    health.failure(end);
                }
                Ok(()) => {
                    let rtt = end - now;
                    health.success(rtt);
                    return Ok(ResolveMeta {
                        upstream: index,
                        rtt,
                    });
                }
                Err(UpstreamError::Timeout) => {
                    trace!(upstream = index, "attempt timed out");
                    // Cut short by the total deadline: no verdict on the upstream.
                    if attempt_end <= total {
                        health.failure(end);
                    }
                }
                Err(error) => {
                    trace!(upstream = index, %error, "attempt failed");
                    failed.insert(index);
                    health.failure(end);
                }
            }
        }
    }
}

/// Is `resp` a "won't answer" reply (FORMERR, NOTIMP, REFUSED)?
fn refuses(resp: &[u8]) -> bool {
    Header::parse(resp).is_ok_and(|h| FAIL_OVER_RCODES.contains(&h.rcode))
}

/// A set of upstream indexes (0..=254), on the stack.
#[derive(Default)]
struct Set([u64; 4]);

impl Set {
    fn insert(&mut self, i: u8) {
        if let Some(word) = self.0.get_mut(usize::from(i / 64)) {
            *word |= 1 << (i % 64);
        }
    }

    fn contains(&self, i: u8) -> bool {
        self.0
            .get(usize::from(i / 64))
            .is_some_and(|word| word & (1 << (i % 64)) != 0)
    }
}

/// One of `max_outstanding` slots. Dropping it frees the slot, also when the `resolve`
/// future is cancelled.
struct Slot<'a>(&'a Cell<usize>);

impl<'a> Slot<'a> {
    fn acquire(count: &'a Cell<usize>, max: usize) -> Option<Self> {
        (count.get() < max).then(|| {
            count.set(count.get() + 1);
            Self(count)
        })
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}
