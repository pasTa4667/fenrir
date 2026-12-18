//! Coalescing: identical questions in flight at the same time share one upstream query
//! (ARCHITECTURE §4.1, ADR-008).
//!
//! When many clients ask the same thing at once (a popular name expiring from every cache),
//! one upstream query answers them all. That saves upstream work, and it also defeats the
//! birthday attack on spoofing (RFC 5452 §5): many identical pending queries would give an
//! attacker many IDs and ports to hit at once. "Identical" is [`QueryKey`]: name (any letter
//! case), type, class, DO and CD. A CD=0 query never shares a CD=1 answer.
//!
//! The query runs in its own local task, not in any caller: a caller that goes away (a
//! cancelled request) can't cancel it or strand the others. The map is bounded; beyond its
//! limits a query simply resolves on its own.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use fenrir_dns_wire::QueryKey;
use tokio::sync::Notify;

use crate::{Resolve, ResolveError, ResolveMeta, RouteId};

/// Most keys in flight at once (SPEC-upstream §8).
const MAX_KEYS: usize = 1_024;
/// Most callers waiting on one key.
const MAX_WAITERS: usize = 256;

type Outcome = Result<(Rc<[u8]>, ResolveMeta), ResolveError>;

/// One in-flight key: the shared result, once there is one.
struct Slot {
    result: RefCell<Option<Outcome>>,
    done: Notify,
    waiters: Cell<usize>,
}

type InFlight = Rc<RefCell<HashMap<(QueryKey, RouteId), Rc<Slot>>>>;

/// Wraps a resolver so concurrent identical queries share one call to it. The daemon wraps
/// its resolver once, outermost, so the recursor (M8) and validator (M9) get it too.
pub struct Coalescing<R> {
    inner: Rc<R>,
    in_flight: InFlight,
    max_keys: usize,
    max_waiters: usize,
}

impl<R: Resolve + 'static> Coalescing<R> {
    /// Coalesces calls to `inner`, with at most 1,024 keys and 256 waiters per key.
    pub fn new(inner: R) -> Self {
        Self {
            inner: Rc::new(inner),
            in_flight: Rc::default(),
            max_keys: MAX_KEYS,
            max_waiters: MAX_WAITERS,
        }
    }

    /// Other limits (tests).
    pub fn with_limits(mut self, max_keys: usize, max_waiters: usize) -> Self {
        self.max_keys = max_keys;
        self.max_waiters = max_waiters;
        self
    }

    /// The wrapped resolver.
    pub fn inner(&self) -> &R {
        &self.inner
    }

    /// Keys being resolved right now.
    pub fn in_flight(&self) -> usize {
        self.in_flight.borrow().len()
    }

    /// The slot to wait on for `key`, joining one or starting one. `None` when a limit is
    /// reached: then the caller resolves on its own.
    fn join(&self, key: &QueryKey, route: RouteId) -> Option<Rc<Slot>> {
        let mut map = self.in_flight.borrow_mut();
        let identity = (key.clone(), route);
        if let Some(slot) = map.get(&identity) {
            if slot.waiters.get() >= self.max_waiters {
                return None;
            }
            slot.waiters.set(slot.waiters.get() + 1);
            return Some(Rc::clone(slot));
        }
        if map.len() >= self.max_keys {
            return None;
        }
        let slot = Rc::new(Slot {
            result: RefCell::new(None),
            done: Notify::new(),
            waiters: Cell::new(1),
        });
        map.insert(identity.clone(), Rc::clone(&slot));
        let (inner, in_flight) = (Rc::clone(&self.inner), Rc::clone(&self.in_flight));
        let (key, task_slot) = (key.clone(), Rc::clone(&slot));
        // Route changes must not join an older in-flight question to another resolver.
        tokio::task::spawn_local(async move {
            let mut bytes = Vec::new();
            let result = inner.resolve(&key, route, &mut bytes).await;
            *task_slot.result.borrow_mut() = Some(result.map(|meta| (Rc::from(bytes), meta)));
            in_flight.borrow_mut().remove(&identity);
            task_slot.done.notify_waiters();
        });
        Some(slot)
    }
}

impl<R: Resolve + 'static> Resolve for Coalescing<R> {
    async fn resolve(
        &self,
        key: &QueryKey,
        route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        out.clear();
        let Some(slot) = self.join(key, route) else {
            return self.inner.resolve(key, route, out).await;
        };
        let _waiting = Waiting(&slot);
        loop {
            // Registered before the check, so the wake-up can't be missed.
            let done = slot.done.notified();
            if let Some(result) = slot.result.borrow().as_ref() {
                let (bytes, meta) = result.as_ref().map_err(|e| *e)?;
                out.extend_from_slice(bytes);
                return Ok(*meta);
            }
            done.await;
        }
    }
}

/// Counts a waiter on a slot while it waits, also if it is cancelled.
struct Waiting<'a>(&'a Slot);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.waiters.set(self.0.waiters.get().saturating_sub(1));
    }
}
