//! `Cache`: a byte-capped map from `QueryKey` to an upstream reply (SPEC-cache §2–§6).

use std::collections::HashMap;
use std::mem::size_of;
use std::time::Instant;

use fenrir_dns_wire::{QueryKey, response_matches, walk_reply};

use crate::rules::{Skip, lifetime, ttl_value};

/// End of the recency list.
const NIL: u32 = u32::MAX;

/// Limits and TTL caps (SPEC-cache §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheOptions {
    /// Byte budget for all entries (SPEC-cache §4). 0 turns the cache off.
    pub capacity: usize,
    /// Cap on a positive entry's lifetime, in seconds.
    pub max_ttl: u32,
    /// Cap on a negative (NXDOMAIN/NODATA) entry's lifetime, in seconds.
    pub negative_max_ttl: u32,
}

impl Default for CacheOptions {
    fn default() -> Self {
        Self {
            capacity: 4 << 20,
            max_ttl: 86_400,
            negative_max_ttl: 3_600,
        }
    }
}

/// Counters since the cache was created.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// `get` found a live entry.
    pub hits: u64,
    /// `get` found nothing, or an expired entry.
    pub misses: u64,
    /// Of the misses: the entry had expired (and was removed).
    pub expired: u64,
    /// Entries stored.
    pub inserted: u64,
    /// Entries removed to make room.
    pub evicted: u64,
    /// Replies `insert` refused (any [`Skip`] reason).
    pub skipped: u64,
}

/// One stored reply.
struct Entry {
    inserted_at: Instant,
    /// Seconds it may be served (SPEC-cache §3).
    lifetime: u32,
    wire: Box<[u8]>,
    ttl_offsets: Box<[u16]>,
    /// What it counts against the budget (SPEC-cache §4).
    cost: usize,
}

/// A slab slot: the entry, its key (to remove it from the map on eviction), its SIEVE bit,
/// and its place in the insertion-order list.
struct Slot {
    key: QueryKey,
    entry: Entry,
    /// Set by a hit; the eviction hand clears it and passes over the entry once.
    visited: bool,
    /// Toward the head (newer).
    prev: u32,
    /// Toward the tail (older).
    next: u32,
}

/// Bytes an entry costs besides its reply and offsets: its slot, its map pair, and an
/// estimate of the map's control bytes and the two boxes' allocator headers.
const ENTRY_OVERHEAD: usize = size_of::<Option<Slot>>() + size_of::<(QueryKey, u32)>() + 16;

/// The response cache. Single-threaded (ADR-001): the pipeline holds it in a `RefCell`.
pub struct Cache {
    options: CacheOptions,
    map: HashMap<QueryKey, u32>,
    slots: Vec<Option<Slot>>,
    free: Vec<u32>,
    /// Newest entry.
    head: u32,
    /// Oldest entry.
    tail: u32,
    /// SIEVE's hand: the next entry eviction looks at; `NIL` starts at the tail.
    hand: u32,
    bytes: usize,
    stats: CacheStats,
    /// Reused for `walk_reply`'s offsets.
    scratch: Vec<u16>,
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache")
            .field("options", &self.options)
            .field("len", &self.map.len())
            .field("bytes", &self.bytes)
            .field("stats", &self.stats)
            .finish()
    }
}

impl Cache {
    /// An empty cache. Allocates nothing until the first insert.
    pub fn new(options: CacheOptions) -> Self {
        Self {
            options,
            map: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            hand: NIL,
            bytes: 0,
            stats: CacheStats::default(),
            scratch: Vec::new(),
        }
    }

    /// On a hit, clears `out`, writes the stored reply with every TTL aged to
    /// `min(orig, lifetime) − age` (SPEC-cache §3) and returns `true`. Returns `false` with
    /// `out` untouched if there is no entry or it has expired (then it's removed).
    /// Allocates nothing if `out` has the capacity.
    pub fn get(&mut self, key: &QueryKey, now: Instant, out: &mut Vec<u8>) -> bool {
        let Some(&idx) = self.map.get(key) else {
            self.stats.misses += 1;
            return false;
        };
        let Some(entry) = self.slot(idx).map(|s| &s.entry) else {
            self.stats.misses += 1;
            return false;
        };
        let age = now.saturating_duration_since(entry.inserted_at).as_secs();
        let age = match u32::try_from(age) {
            Ok(age) if age < entry.lifetime => age,
            _ => {
                self.remove(idx);
                self.stats.expired += 1;
                self.stats.misses += 1;
                return false;
            }
        };
        out.clear();
        out.extend_from_slice(&entry.wire);
        for &at in &entry.ttl_offsets {
            let at = usize::from(at);
            if let Some(field) = out.get_mut(at..).and_then(<[u8]>::first_chunk_mut::<4>) {
                let orig = ttl_value(u32::from_be_bytes(*field));
                *field = (orig.min(entry.lifetime) - age).to_be_bytes();
            }
        }
        if let Some(slot) = self.slot_mut(idx) {
            slot.visited = true;
        }
        self.stats.hits += 1;
        true
    }

    /// Stores `reply`, the upstream's answer to `key`, if SPEC-cache §5 allows it, replacing
    /// any entry for `key`. Evicts entries (SIEVE, SPEC-cache §6) until it fits.
    pub fn insert(&mut self, key: &QueryKey, reply: &[u8], now: Instant) -> Result<(), Skip> {
        let result = self.try_insert(key, reply, now);
        if result.is_err() {
            self.stats.skipped += 1;
        }
        result
    }

    fn try_insert(&mut self, key: &QueryKey, reply: &[u8], now: Instant) -> Result<(), Skip> {
        if self.options.capacity == 0 {
            return Err(Skip::Disabled);
        }
        let info = walk_reply(reply, &mut self.scratch).map_err(|_| Skip::Malformed)?;
        let lifetime = lifetime(&info, &self.options)?;
        // A reply for another question would be served to every later asker of `key`.
        if !response_matches(reply, info.header.id, key) {
            return Err(Skip::Malformed);
        }
        let cost = reply.len() + 2 * self.scratch.len() + ENTRY_OVERHEAD;
        if cost > self.options.capacity / 8 {
            return Err(Skip::TooLarge);
        }
        if let Some(&old) = self.map.get(key) {
            self.remove(old);
        }
        while self.bytes + cost > self.options.capacity && self.tail != NIL {
            self.evict_one();
        }
        let slot = Slot {
            key: key.clone(),
            entry: Entry {
                inserted_at: now,
                lifetime,
                wire: reply.into(),
                ttl_offsets: self.scratch.as_slice().into(),
                cost,
            },
            visited: false,
            prev: NIL,
            next: NIL,
        };
        let idx = match self.free.pop() {
            Some(idx) => {
                if let Some(free) = self.slots.get_mut(idx as usize) {
                    *free = Some(slot);
                }
                idx
            }
            None => {
                // The budget bounds the entry count far below u32::MAX (each costs > 500 B).
                let idx = u32::try_from(self.slots.len()).map_err(|_| Skip::TooLarge)?;
                self.slots.push(Some(slot));
                idx
            }
        };
        self.map.insert(key.clone(), idx);
        self.push_front(idx);
        self.bytes += cost;
        self.stats.inserted += 1;
        Ok(())
    }

    /// Counters since creation.
    pub fn stats(&self) -> CacheStats {
        self.stats
    }

    /// Whether an entry for `key` is stored (expired or not). Unlike [`get`](Self::get), it
    /// changes nothing: no hit is recorded.
    pub fn contains(&self, key: &QueryKey) -> bool {
        self.map.contains_key(key)
    }

    /// Number of entries, expired ones included until they are noticed.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// No entries.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Sum of the entries' costs (SPEC-cache §4); never above the capacity.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    fn slot(&self, idx: u32) -> Option<&Slot> {
        self.slots.get(idx as usize).and_then(Option::as_ref)
    }

    fn slot_mut(&mut self, idx: u32) -> Option<&mut Slot> {
        self.slots.get_mut(idx as usize).and_then(Option::as_mut)
    }

    /// SIEVE (Zhang et al., NSDI '24): from the hand toward newer entries, wrapping to the
    /// tail, clear each visited bit until an unvisited entry is found, and evict it. The hand
    /// stays where it stopped. Measured against LRU and S3-FIFO in `benches/eviction.rs`.
    fn evict_one(&mut self) {
        // The hand is `NIL` or a live entry (`remove` moves it off an entry it removes); the
        // tail is live whenever the cache isn't empty, so an entry is always evicted.
        let mut idx = if self.slot(self.hand).is_some() {
            self.hand
        } else {
            self.tail
        };
        // Each pass clears a bit, so this ends within two rounds of the list.
        while let Some(slot) = self.slot_mut(idx) {
            if !slot.visited {
                break;
            }
            slot.visited = false;
            idx = if slot.prev == NIL {
                self.tail
            } else {
                slot.prev
            };
        }
        if self.slot(idx).is_some() {
            // `remove` moves the hand on to the next newer entry.
            self.hand = idx;
            self.remove(idx);
            self.stats.evicted += 1;
        }
    }

    /// Removes the entry at `idx` from the list, the map and the slab.
    fn remove(&mut self, idx: u32) {
        if self.hand == idx {
            self.hand = self.slot(idx).map_or(NIL, |s| s.prev);
        }
        self.unlink(idx);
        if let Some(slot) = self.slots.get_mut(idx as usize).and_then(Option::take) {
            self.map.remove(&slot.key);
            self.bytes -= slot.entry.cost;
            self.free.push(idx);
        }
    }

    /// Takes `idx` out of the list.
    fn unlink(&mut self, idx: u32) {
        let Some((prev, next)) = self.slot(idx).map(|s| (s.prev, s.next)) else {
            return;
        };
        match self.slot_mut(prev) {
            Some(p) => p.next = next,
            None => self.head = next,
        }
        match self.slot_mut(next) {
            Some(n) => n.prev = prev,
            None => self.tail = prev,
        }
    }

    /// Makes `idx` the newest entry.
    fn push_front(&mut self, idx: u32) {
        let old_head = self.head;
        if let Some(s) = self.slot_mut(idx) {
            s.prev = NIL;
            s.next = old_head;
        }
        match self.slot_mut(old_head) {
            Some(h) => h.prev = idx,
            None => self.tail = idx,
        }
        self.head = idx;
    }
}
