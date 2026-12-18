//! Eviction policies compared on DNS-like traces (SPEC-cache §6, M3.7): LRU, SIEVE and
//! S3-FIFO under the same byte budget.
//!
//! Prints a hit-ratio table first, then criterion measures each policy's time per trace.
//! The policies are small simulators keyed by `u64` with a byte size per object, not the
//! real `Cache`: hit ratio depends only on the policy, and the simulators share one list
//! structure, so their costs compare fairly.
//!
//! Traces (deterministic, SplitMix64): a Zipf(α) popularity over 50k names, with a share of
//! one-hit wonders (unique names asked once: random subdomains, telemetry, typos), and one
//! with a scan (a burst of 20k unique names in the middle).

use std::collections::{HashMap, HashSet, VecDeque};
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};

/// Bytes an entry costs besides its reply (the real cache's overhead, decision-log #66).
const OVERHEAD: u64 = 620;
const NAMES: usize = 50_000;
const REQUESTS: usize = 400_000;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// One request: a key and the size its entry would cost.
#[derive(Clone, Copy)]
struct Req {
    key: u64,
    size: u64,
}

fn size_of_key(key: u64) -> u64 {
    // Replies of 80–500 bytes, fixed per name.
    OVERHEAD + 80 + (key.wrapping_mul(0x9e37_79b9) % 420)
}

/// Zipf(`alpha`) over `NAMES` names, with `wonders` of the requests going to unique names,
/// and optionally a scan of 20k unique names halfway through.
fn trace(alpha: f64, wonders: f64, scan: bool, seed: u64) -> Vec<Req> {
    let mut rng = Rng(seed);
    let weights: Vec<f64> = (1..=NAMES).map(|r| 1.0 / (r as f64).powf(alpha)).collect();
    let total: f64 = weights.iter().sum();
    let mut cdf = Vec::with_capacity(NAMES);
    let mut acc = 0.0;
    for w in weights {
        acc += w / total;
        cdf.push(acc);
    }
    let mut next_unique = 1u64 << 40;
    let mut unique = || {
        next_unique += 1;
        next_unique
    };
    let mut out = Vec::with_capacity(REQUESTS + 20_000);
    for i in 0..REQUESTS {
        if scan && i == REQUESTS / 2 {
            out.extend((0..20_000).map(|_| {
                let key = unique();
                Req {
                    key,
                    size: size_of_key(key),
                }
            }));
        }
        let key = if rng.unit() < wonders {
            unique()
        } else {
            let u = rng.unit();
            cdf.partition_point(|&c| c < u) as u64
        };
        out.push(Req {
            key,
            size: size_of_key(key),
        });
    }
    out
}

const NIL: usize = usize::MAX;

/// A doubly-linked list over a slab, keyed by `u64`: the structure all three policies use.
#[derive(Default)]
struct List {
    nodes: Vec<Node>,
    free: Vec<usize>,
    head: usize,
    tail: usize,
    bytes: u64,
    len: usize,
}

#[derive(Clone, Copy)]
struct Node {
    key: u64,
    size: u64,
    /// SIEVE: visited bit (0/1). S3-FIFO: frequency (0..=3).
    mark: u8,
    prev: usize,
    next: usize,
}

impl List {
    fn new() -> Self {
        Self {
            head: NIL,
            tail: NIL,
            ..Self::default()
        }
    }

    fn push_front(&mut self, key: u64, size: u64, mark: u8) -> usize {
        let node = Node {
            key,
            size,
            mark,
            prev: NIL,
            next: self.head,
        };
        let i = match self.free.pop() {
            Some(i) => {
                self.nodes[i] = node;
                i
            }
            None => {
                self.nodes.push(node);
                self.nodes.len() - 1
            }
        };
        if self.head != NIL {
            self.nodes[self.head].prev = i;
        } else {
            self.tail = i;
        }
        self.head = i;
        self.bytes += size;
        self.len += 1;
        i
    }

    fn remove(&mut self, i: usize) -> Node {
        let n = self.nodes[i];
        if n.prev != NIL {
            self.nodes[n.prev].next = n.next;
        } else {
            self.head = n.next;
        }
        if n.next != NIL {
            self.nodes[n.next].prev = n.prev;
        } else {
            self.tail = n.prev;
        }
        self.free.push(i);
        self.bytes -= n.size;
        self.len -= 1;
        n
    }
}

trait Policy {
    fn name(&self) -> &'static str;
    /// Looks `r` up; on a miss, inserts it. Returns whether it was a hit.
    fn access(&mut self, r: Req) -> bool;
}

struct Lru {
    cap: u64,
    map: HashMap<u64, usize>,
    list: List,
}

impl Policy for Lru {
    fn name(&self) -> &'static str {
        "LRU"
    }

    fn access(&mut self, r: Req) -> bool {
        if let Some(&i) = self.map.get(&r.key) {
            let n = self.list.remove(i);
            let j = self.list.push_front(n.key, n.size, 0);
            self.map.insert(r.key, j);
            return true;
        }
        while self.list.bytes + r.size > self.cap && self.list.tail != NIL {
            let n = self.list.remove(self.list.tail);
            self.map.remove(&n.key);
        }
        let i = self.list.push_front(r.key, r.size, 0);
        self.map.insert(r.key, i);
        false
    }
}

/// SIEVE (Zhang et al., NSDI '24): FIFO order, a visited bit set on a hit, and a hand that
/// walks from the tail, clearing bits, to the first unvisited entry.
struct Sieve {
    cap: u64,
    map: HashMap<u64, usize>,
    list: List,
    hand: usize,
}

impl Policy for Sieve {
    fn name(&self) -> &'static str {
        "SIEVE"
    }

    fn access(&mut self, r: Req) -> bool {
        if let Some(&i) = self.map.get(&r.key) {
            self.list.nodes[i].mark = 1;
            return true;
        }
        while self.list.bytes + r.size > self.cap && self.list.tail != NIL {
            let mut h = if self.hand == NIL {
                self.list.tail
            } else {
                self.hand
            };
            while self.list.nodes[h].mark == 1 {
                self.list.nodes[h].mark = 0;
                h = self.list.nodes[h].prev;
                if h == NIL {
                    h = self.list.tail;
                }
            }
            self.hand = self.list.nodes[h].prev;
            let n = self.list.remove(h);
            self.map.remove(&n.key);
        }
        let i = self.list.push_front(r.key, r.size, 0);
        self.map.insert(r.key, i);
        false
    }
}

/// S3-FIFO (Yang et al., SOSP '23): a small FIFO (10 % of the bytes) filters one-hit
/// wonders, a main FIFO with 2-bit frequencies keeps the rest, and a ghost FIFO of recently
/// evicted keys sends returning names straight to main.
struct S3Fifo {
    cap: u64,
    small: List,
    main: List,
    /// Key → (in small?, index).
    map: HashMap<u64, (bool, usize)>,
    ghost: VecDeque<u64>,
    ghost_set: HashSet<u64>,
}

impl S3Fifo {
    fn evict(&mut self) {
        if self.small.bytes >= self.cap / 10 || self.main.tail == NIL {
            // From small: accessed again → main, else out (into the ghost).
            let t = self.small.tail;
            let n = self.small.remove(t);
            if n.mark > 0 {
                let j = self.main.push_front(n.key, n.size, 0);
                self.map.insert(n.key, (false, j));
            } else {
                self.map.remove(&n.key);
                self.ghost.push_back(n.key);
                self.ghost_set.insert(n.key);
                if self.ghost.len() > self.main.len.max(1)
                    && let Some(old) = self.ghost.pop_front()
                {
                    self.ghost_set.remove(&old);
                }
            }
        } else {
            // From main: reinsert while the frequency is above 0, decrementing it.
            loop {
                let t = self.main.tail;
                let n = self.main.remove(t);
                if n.mark > 0 {
                    let j = self.main.push_front(n.key, n.size, n.mark - 1);
                    self.map.insert(n.key, (false, j));
                } else {
                    self.map.remove(&n.key);
                    break;
                }
            }
        }
    }
}

impl Policy for S3Fifo {
    fn name(&self) -> &'static str {
        "S3-FIFO"
    }

    fn access(&mut self, r: Req) -> bool {
        if let Some(&(in_small, i)) = self.map.get(&r.key) {
            let list = if in_small {
                &mut self.small
            } else {
                &mut self.main
            };
            list.nodes[i].mark = (list.nodes[i].mark + 1).min(3);
            return true;
        }
        while self.small.bytes + self.main.bytes + r.size > self.cap
            && (self.small.tail != NIL || self.main.tail != NIL)
        {
            self.evict();
        }
        if self.ghost_set.remove(&r.key) {
            let i = self.main.push_front(r.key, r.size, 0);
            self.map.insert(r.key, (false, i));
        } else {
            let i = self.small.push_front(r.key, r.size, 0);
            self.map.insert(r.key, (true, i));
        }
        false
    }
}

fn policies(cap: u64) -> Vec<Box<dyn Policy>> {
    vec![
        Box::new(Lru {
            cap,
            map: HashMap::new(),
            list: List::new(),
        }),
        Box::new(Sieve {
            cap,
            map: HashMap::new(),
            list: List::new(),
            hand: NIL,
        }),
        Box::new(S3Fifo {
            cap,
            small: List::new(),
            main: List::new(),
            map: HashMap::new(),
            ghost: VecDeque::new(),
            ghost_set: HashSet::new(),
        }),
    ]
}

fn hit_ratio(p: &mut dyn Policy, t: &[Req]) -> f64 {
    let hits = t.iter().filter(|&&r| p.access(r)).count();
    hits as f64 / t.len() as f64
}

fn traces() -> Vec<(&'static str, Vec<Req>)> {
    vec![
        ("zipf 0.8, 30% wonders", trace(0.8, 0.3, false, 1)),
        ("zipf 1.0, 30% wonders", trace(1.0, 0.3, false, 2)),
        ("zipf 1.0, 10% wonders", trace(1.0, 0.1, false, 3)),
        ("zipf 1.0, 30% + scan", trace(1.0, 0.3, true, 4)),
    ]
}

fn print_hit_ratios() {
    // 4 MiB (the default, ≈ 4,500 of these entries) and 1 MiB.
    for cap in [4u64 << 20, 1 << 20] {
        println!("\nhit ratio, capacity {} KiB", cap >> 10);
        println!(
            "{:<24} {:>8} {:>8} {:>8}",
            "trace", "LRU", "SIEVE", "S3-FIFO"
        );
        for (name, t) in traces() {
            let ratios: Vec<String> = policies(cap)
                .iter_mut()
                .map(|p| format!("{:.2}%", 100.0 * hit_ratio(p.as_mut(), &t)))
                .collect();
            println!(
                "{:<24} {:>8} {:>8} {:>8}",
                name, ratios[0], ratios[1], ratios[2]
            );
        }
    }
    println!();
}

fn bench(c: &mut Criterion) {
    print_hit_ratios();
    let t = trace(1.0, 0.3, false, 2);
    let mut g = c.benchmark_group("eviction/400k requests");
    g.sample_size(10);
    for i in 0..3 {
        let name = policies(1)[i].name();
        g.bench_function(name, |b| {
            b.iter(|| {
                let mut p = policies(4 << 20).swap_remove(i);
                black_box(hit_ratio(p.as_mut(), black_box(&t)))
            })
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
