//! The forwarder: asks configured upstreams until one answers (SPEC-upstream §5).
//!
//! One query is built from the key, then sent in *attempts*: each attempt goes to one
//! upstream with its own deadline, socket, source port and ID (RFC 5452). An upstream that
//! fails fast (I/O error, or REFUSED/NOTIMP/FORMERR) is not asked again for this query, so a
//! refusing server can't cause a tight loop; one that timed out may be asked again. The total
//! deadline bounds the whole thing, so the client hears SERVFAIL before its own retry.

use std::cell::Cell;
use std::time::Duration;

use fenrir_dns_wire::{Header, QueryKey, write_query};
use tokio::time::Instant;
use tracing::trace;

use crate::{Resolve, ResolveError, ResolveMeta, RouteId, Transport, UpstreamError};

/// At most this many upstreams; [`ResolveMeta::upstream`] is a `u8` index.
const MAX_UPSTREAMS: usize = 255;
/// RCODEs that mean "this server won't answer this", not "this is the answer"
/// (RFC 1035 §4.1.1): FORMERR, NOTIMP, REFUSED. SERVFAIL and NXDOMAIN are answers.
const FAIL_OVER_RCODES: [u8; 3] = [1, 4, 5];

/// Forwarder limits. Defaults are in SPEC-upstream §5.
#[derive(Clone, Debug)]
pub struct ForwarderOptions {
    /// How long one attempt waits for its reply (default 1 s).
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
    options: ForwarderOptions,
    outstanding: Cell<usize>,
}

impl<T: Transport> Forwarder<T> {
    /// A forwarder over `upstreams`, in configuration order. Only the first 255 are used; with
    /// none, every query fails with [`ResolveError::AllFailed`]. The daemon's config check
    /// rejects both cases before this.
    pub fn new(mut upstreams: Vec<T>, options: ForwarderOptions) -> Self {
        upstreams.truncate(MAX_UPSTREAMS);
        Self {
            upstreams,
            options,
            outstanding: Cell::new(0),
        }
    }

    /// The upstreams, in configuration order.
    pub fn upstreams(&self) -> &[T] {
        &self.upstreams
    }

    /// The next upstream to try: the first one not yet tried in this round and not failed.
    /// When every live upstream has been tried, a new round starts.
    fn pick(&self, tried: &mut Set, failed: &Set) -> Option<u8> {
        let live = || (0..self.upstreams.len()).filter_map(|i| u8::try_from(i).ok());
        let fresh = live().find(|&i| !tried.contains(i) && !failed.contains(i));
        let index = fresh.or_else(|| {
            *tried = Set::default();
            live().find(|&i| !failed.contains(i))
        })?;
        tried.insert(index);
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
            let Some(index) = self.pick(&mut tried, &failed) else {
                return Err(ResolveError::AllFailed);
            };
            let Some(upstream) = self.upstreams.get(usize::from(index)) else {
                return Err(ResolveError::AllFailed);
            };
            let deadline = (now + self.options.attempt_timeout).min(total);
            match upstream.exchange(&mut query, key, deadline, out).await {
                Ok(()) if refuses(out) => {
                    trace!(upstream = index, "upstream refused, failing over");
                    out.clear();
                    failed.insert(index);
                }
                Ok(()) => {
                    return Ok(ResolveMeta {
                        upstream: index,
                        rtt: now.elapsed(),
                    });
                }
                Err(UpstreamError::Timeout) => trace!(upstream = index, "attempt timed out"),
                Err(error) => {
                    trace!(upstream = index, %error, "attempt failed");
                    failed.insert(index);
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
