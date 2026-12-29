//! Space-Saving heavy hitters: O(capacity) updates, strictly bounded names.
use std::net::IpAddr;
/// Approximate heavy-hitter counters; every estimate has an explicit overcount bound.
pub struct HeavyHitters<T> {
    entries: Vec<(T, u64, u64)>,
    capacity: usize,
}
impl<T> Default for HeavyHitters<T> {
    /// 128 keys.
    fn default() -> Self {
        Self {
            entries: Vec::with_capacity(128),
            capacity: 128,
        }
    }
}
impl<T: Eq + Clone> HeavyHitters<T> {
    /// At most 4096 distinct retained keys.
    pub fn new(capacity: usize) -> Result<Self, crate::Error> {
        if !(1..=4096).contains(&capacity) {
            return Err(crate::Error::Limits);
        }
        Ok(Self {
            entries: Vec::with_capacity(capacity),
            capacity,
        })
    }
    /// Increment a key; when full, replace the minimum with estimate min+1 and error min.
    pub fn record(&mut self, key: T) {
        if let Some((_, count, _)) = self.entries.iter_mut().find(|e| e.0 == key) {
            *count = count.saturating_add(1);
            return;
        }
        if self.entries.len() < self.capacity {
            self.entries.push((key, 1, 0));
            return;
        }
        if let Some(entry) = self.entries.iter_mut().min_by_key(|e| e.1) {
            let min = entry.1;
            *entry = (key, min.saturating_add(1), min);
        }
    }
    /// Largest estimates first: (key, estimated count, maximum overcount).
    pub fn top(&self) -> Vec<(T, u64, u64)> {
        let mut entries = self.entries.clone();
        entries.sort_by_key(|e| std::cmp::Reverse(e.1));
        entries
    }
}
/// Whether a status code means "blocked", also through a CNAME.
pub fn is_blocked(status: u8) -> bool {
    matches!(status, 2..=5 | 7)
}
/// Totals count consumed events, independent of recent-ring eviction and intern drops.
#[derive(Default)]
pub struct Stats {
    /// All consumed queries (not full-intake drops).
    pub total: u64,
    /// Unsuccessful batch writes (periodic failures keep one bounded retry copy).
    pub write_failures: u64,
    /// Events dropped because bounded intern tables were pinned/full.
    pub intern_dropped: u64,
    /// Persistence copies dropped while the pending batch was full.
    pub persistence_dropped: u64,
    /// Stable status-code totals (SPEC-query-log).
    pub statuses: [u64; 11],
    /// Approximate top domains, bounded to 128 retained names.
    pub domains: HeavyHitters<String>,
    /// The same for blocked queries only.
    pub blocked: HeavyHitters<String>,
    /// Approximate top clients, bounded to 128 addresses.
    pub clients: HeavyHitters<IpAddr>,
}
impl Stats {
    pub(crate) fn record(&mut self, name: &str, client: IpAddr, status: u8) {
        self.total = self.total.saturating_add(1);
        if let Some(count) = self.statuses.get_mut(usize::from(status)) {
            *count = count.saturating_add(1);
        }
        self.domains.record(name.to_owned());
        if is_blocked(status) {
            self.blocked.record(name.to_owned());
        }
        self.clients.record(client);
    }
}
