//! Runtime-local bounded intake; no allocation or synchronization lock in `record`.
use crate::intern::Table;
use fenrir_dns_wire::NameBuf;
use fenrir_pipeline::{QueryEvent, QueryEventSink, Status};
use fenrir_policy::BlockReason;
use fenrir_store::HistoryRow;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    net::IpAddr,
    rc::Rc,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

/// Validated bounds for queue, ring, name/client tables and pending persistence.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Fixed-size intake slots.
    pub queue: usize,
    /// Retained recent events.
    pub ring: usize,
    /// Interned names, including pending references.
    pub names: usize,
    /// Interned text bytes.
    pub name_bytes: usize,
    /// Distinct clients.
    pub clients: usize,
    /// Pending persistence events.
    pub pending: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            queue: 1024,
            ring: 100_000,
            names: 16_384,
            name_bytes: 2 << 20,
            clients: 4096,
            pending: 100_000,
        }
    }
}
#[derive(Clone)]
struct Incoming {
    name: NameBuf,
    client: IpAddr,
    event: Event,
}
struct Intake {
    queue: RefCell<VecDeque<Incoming>>,
    cap: usize,
    closed: Cell<bool>,
    dropped: Cell<u64>,
    notify: Notify,
}
/// Cloneable non-blocking pipeline sink, used only on the owning runtime thread.
#[derive(Clone)]
pub struct Sink(Rc<Intake>);
impl Sink {
    pub(crate) async fn notified(&self) {
        self.0.notify.notified().await;
    }
    pub(crate) fn is_closed(&self) -> bool {
        self.0.closed.get()
    }
    /// Queue-full or closed intake drops.
    pub fn dropped(&self) -> u64 {
        self.0.dropped.get()
    }
    /// Stop accepting new events, waking the collector to drain.
    pub fn close(&self) {
        self.0.closed.set(true);
        self.0.notify.notify_one();
    }
}
impl QueryEventSink for Sink {
    fn record(&self, q: &QueryEvent<'_>) {
        let mut queue = self.0.queue.borrow_mut();
        if self.0.closed.get() || queue.len() >= self.0.cap {
            self.0.dropped.set(self.0.dropped.get().saturating_add(1));
            return;
        }
        let at_ms = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(i64::MAX);
        let status = match q.status {
            Status::Local => 6,
            Status::Cname(_) => 7,
            Status::Forwarded(_) => 0,
            Status::Cached(_) => 1,
            Status::Blocked(BlockReason::Gravity) => 2,
            Status::Blocked(BlockReason::ExactDeny) => 3,
            Status::Blocked(BlockReason::RegexDeny(_)) => 4,
            Status::Blocked(BlockReason::Special(_)) => 5,
            Status::NotImplemented => 8,
            Status::Refused => 9,
            Status::ServFail => 10,
        };
        let event = Event {
            at_ms,
            domain: 0,
            client: 0,
            qtype: q.qtype,
            status,
            rcode: q.rcode,
            upstream: q.upstream,
            duration_us: u32::try_from(q.duration.as_micros()).unwrap_or(u32::MAX),
            protocol: u8::from(q.protocol == fenrir_dns_server::Protocol::Tcp),
        };
        queue.push_back(Incoming {
            name: q.qname.clone(),
            client: q.client,
            event,
        });
        self.0.notify.notify_one();
    }
}
#[derive(Clone, Copy)]
struct Event {
    at_ms: i64,
    domain: u32,
    client: u32,
    qtype: u16,
    status: u8,
    rcode: u8,
    upstream: Option<u8>,
    duration_us: u32,
    protocol: u8,
}
/// Bounded recent history and pending batch owner. Use on the same thread as its sink.
pub struct Log {
    pub(crate) intake: Sink,
    limits: Limits,
    ring: VecDeque<Event>,
    /// Events ever put into the ring; the newest one's sequence number + 1.
    added: u64,
    pending: Vec<Event>,
    names: Table<Arc<str>>,
    clients: Table<IpAddr>,
    pub(crate) stats: crate::Stats,
}
impl Log {
    /// Reject unreasonable bounds before allocating any queue.
    pub fn new(limits: Limits) -> Result<(Sink, Self), crate::Error> {
        if [
            limits.queue,
            limits.ring,
            limits.names,
            limits.clients,
            limits.pending,
        ]
        .into_iter()
        .any(|n| n == 0 || n > 1_000_000)
            || limits.name_bytes == 0
            || limits.name_bytes > 64 << 20
        {
            return Err(crate::Error::Limits);
        }
        let intake = Sink(Rc::new(Intake {
            queue: RefCell::new(VecDeque::with_capacity(limits.queue)),
            cap: limits.queue,
            closed: Cell::new(false),
            dropped: Cell::new(0),
            notify: Notify::new(),
        }));
        Ok((
            intake.clone(),
            Self {
                intake,
                limits,
                ring: VecDeque::with_capacity(limits.ring),
                added: 0,
                pending: Vec::with_capacity(limits.pending),
                names: Table::new(limits.names, limits.name_bytes),
                clients: Table::new(limits.clients, usize::MAX),
                stats: crate::Stats::default(),
            },
        ))
    }
    /// Cumulative counters and bounded approximate top-N lists.
    pub fn stats(&self) -> &crate::Stats {
        &self.stats
    }

    /// Events lost anywhere: before the ring, or only for the history.
    pub fn dropped(&self) -> u64 {
        let stats = &self.stats;
        self.intake.dropped() + stats.intern_dropped + stats.persistence_dropped
    }

    /// Events retained in the recent ring.
    pub fn len(&self) -> usize {
        self.ring.len()
    }
    /// Whether the ring is empty.
    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }
    /// Live interned domain count.
    pub fn name_count(&self) -> usize {
        self.names.len()
    }
    fn release(&mut self, e: Event) {
        self.names.release(e.domain);
        self.clients.release(e.client);
    }
    fn evict(&mut self) -> bool {
        if let Some(e) = self.ring.pop_front() {
            self.release(e);
            true
        } else {
            false
        }
    }
    /// Consume current intake; string allocation/interning occurs here, never in the sink.
    pub fn drain(&mut self) {
        loop {
            let item = self.intake.0.queue.borrow_mut().pop_front();
            let Some(mut item) = item else { break };
            self.stats
                .record(item.name.as_str(), item.client, item.event.status);
            if self.ring.len() == self.limits.ring {
                self.evict();
            }
            let name: Arc<str> = Arc::from(item.name.as_str());
            let domain = loop {
                if let Some(id) = self.names.acquire(name.clone(), name.len()) {
                    break Some(id);
                }
                if !self.evict() {
                    break None;
                }
            };
            let Some(domain) = domain else {
                self.stats.intern_dropped += 1;
                continue;
            };
            let client = loop {
                if let Some(id) = self.clients.acquire(item.client, 16) {
                    break Some(id);
                }
                if !self.evict() {
                    break None;
                }
            };
            let Some(client) = client else {
                self.names.release(domain);
                self.stats.intern_dropped += 1;
                continue;
            };
            item.event.domain = domain;
            item.event.client = client;
            self.ring.push_back(item.event);
            self.added += 1;
            if self.pending.len() < self.limits.pending {
                self.names.retain(domain);
                self.clients.retain(client);
                self.pending.push(item.event);
            } else {
                self.stats.persistence_dropped += 1;
            }
        }
    }
    /// Events from sequence number `after` on, or the newest without it: at most `limit`, oldest
    /// first. Returns the number to continue from, how many were gone before they could be read,
    /// and the events.
    pub fn recent(&self, after: Option<u64>, limit: usize) -> (u64, u64, Vec<HistoryRow>) {
        let oldest = self.added - self.ring.len() as u64;
        // A number that doesn't exist yet is from before a restart: start over.
        let after = after.filter(|after| *after <= self.added);
        let start = after.map_or_else(
            || self.added - self.ring.len().min(limit) as u64,
            |after| after.max(oldest),
        );
        let missed = start - after.unwrap_or(start);
        let skip = usize::try_from(start - oldest).unwrap_or(usize::MAX);
        let events = self.ring.iter().skip(skip).take(limit);
        let events: Vec<_> = events.filter_map(|e| self.row(e)).collect();
        (start + events.len() as u64, missed, events)
    }
    /// The event with its interned name and client written out.
    fn row(&self, e: &Event) -> Option<HistoryRow> {
        Some(HistoryRow {
            at_ms: e.at_ms,
            client: self.clients.get(e.client)?.to_string(),
            domain: self.names.get(e.domain)?.to_string(),
            qtype: e.qtype,
            status: e.status,
            rcode: e.rcode,
            upstream: e.upstream,
            duration_us: e.duration_us,
            protocol: e.protocol,
        })
    }
    /// Convert one pending batch to owned durable rows, releasing its intern references.
    pub fn take_pending(&mut self) -> Vec<HistoryRow> {
        let events = std::mem::replace(&mut self.pending, Vec::with_capacity(self.limits.pending));
        let mut rows = Vec::with_capacity(events.len());
        for e in events {
            rows.extend(self.row(&e));
            self.release(e);
        }
        rows
    }
}
impl Drop for Log {
    fn drop(&mut self) {
        self.intake.close();
    }
}
