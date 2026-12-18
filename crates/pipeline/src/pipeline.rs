//! `Pipeline`: the server's handler (SPEC-pipeline §3, §4).

use std::cell::RefCell;
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use fenrir_cache::{Cache, CacheOptions, CacheStats};
use fenrir_dns_server::{Handler, Outcome, Request};
use fenrir_dns_wire::{
    BlockedReply, QueryView, Rcode, patch_id, restore_question_case, set_opt_payload, strip_opt,
    write_blocked, write_error_response,
};
use fenrir_policy::{Decision, PolicySnapshot};
use fenrir_upstream::{Resolve, RouteId};
use tracing::{debug, trace};

use crate::event::{NoopSink, QueryEvent, QueryEventSink, Status};

/// Opcode QUERY, the only one we implement (RFC 1035 §4.1.1).
const OPCODE_QUERY: u8 = 0;
/// Zone transfer QTYPEs (RFC 1995, RFC 5936): never forwarded.
const QTYPE_IXFR: u16 = 251;
const QTYPE_AXFR: u16 = 252;

/// Decides, then answers locally or through resolver `R`, and reports to sink `S`.
#[derive(Debug)]
pub struct Pipeline<R, S = NoopSink> {
    resolver: R,
    policy: Arc<ArcSwap<PolicySnapshot>>,
    sink: S,
    /// The UDP payload size our OPTs advertise (`server.max_udp_payload`).
    payload_size: u16,
    /// Forwarded answers (SPEC-pipeline §3a). Never borrowed across an `.await`.
    cache: RefCell<Cache>,
}

impl<R: Resolve, S: QueryEventSink> Pipeline<R, S> {
    /// A pipeline over `resolver` and the shared `policy`, reporting to `sink`, advertising
    /// `payload_size` to EDNS clients.
    pub fn new(
        resolver: R,
        policy: Arc<ArcSwap<PolicySnapshot>>,
        sink: S,
        payload_size: u16,
    ) -> Self {
        Self {
            resolver,
            policy,
            sink,
            payload_size,
            cache: RefCell::new(Cache::new(CacheOptions {
                capacity: 0,
                ..CacheOptions::default()
            })),
        }
    }

    /// Answers forwarded queries from `cache` when it can. Without it, every forwarded
    /// query is resolved.
    pub fn with_cache(mut self, cache: Cache) -> Self {
        self.cache = RefCell::new(cache);
        self
    }

    /// The resolver (tests and stats).
    pub fn resolver(&self) -> &R {
        &self.resolver
    }

    /// The cache's counters (tests and stats).
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.borrow().stats()
    }

    /// The flow of SPEC-pipeline §3. Returns what happened and which upstream answered.
    async fn answer(&self, req: &Request<'_>, out: &mut Vec<u8>) -> (Outcome, Status, Option<u8>) {
        let q = &req.query;
        if q.header().opcode != OPCODE_QUERY {
            return (
                error_reply(q, Rcode::NotImp, out),
                Status::NotImplemented,
                None,
            );
        }
        // A signature covers the client's exact bytes; the rebuilt query can't carry it.
        if q.is_signed() || matches!(q.qtype(), QTYPE_AXFR | QTYPE_IXFR) {
            return (error_reply(q, Rcode::Refused, out), Status::Refused, None);
        }
        // One snapshot per query, released before any `.await`.
        let (forward, route) = {
            let policy = self.policy.load();
            match policy.decide(req.client.ip(), q.qname(), q.qtype()) {
                Decision::Block(reason) => {
                    let settings = policy.reply();
                    let reply = BlockedReply {
                        answer: policy.blocked_answer(reason, q.qtype(), req.local),
                        ttl: settings.ttl,
                        payload_size: self.payload_size,
                        ede: settings.ede_for(reason),
                    };
                    write_blocked(q, &reply, out);
                    trace!(qname = q.qname().as_str(), ?reason, "blocked");
                    return (Outcome::Reply, Status::Blocked(reason), None);
                }
                Decision::Forward(reason) => (reason, RouteId(policy.route(q.qname()))),
            }
        };
        let key = q.key();
        if route == RouteId::DEFAULT && self.cache.borrow_mut().get(&key, now(), out) {
            if self.adjust(q, out) {
                trace!(qname = q.qname().as_str(), "cached");
                return (Outcome::Reply, Status::Cached(forward), None);
            }
            return (error_reply(q, Rcode::ServFail, out), Status::ServFail, None);
        }
        let resolved = self.resolver.resolve(&key, route, out).await;
        if resolved.is_ok() && route == RouteId::DEFAULT {
            // The raw reply, OPT and all: each later client gets its own fix-up (§4).
            if let Err(skip) = self.cache.borrow_mut().insert(&key, out, now()) {
                trace!(qname = q.qname().as_str(), %skip, "not cached");
            }
        }
        match resolved {
            Ok(meta) if self.adjust(q, out) => {
                trace!(
                    qname = q.qname().as_str(),
                    upstream = meta.upstream,
                    "forwarded"
                );
                (
                    Outcome::Reply,
                    Status::Forwarded(forward),
                    Some(meta.upstream),
                )
            }
            Ok(_) => {
                debug!(
                    qname = q.qname().as_str(),
                    "upstream reply couldn't be adjusted"
                );
                (error_reply(q, Rcode::ServFail, out), Status::ServFail, None)
            }
            Err(error) => {
                debug!(qname = q.qname().as_str(), qtype = q.qtype(), %error, "resolve failed");
                (error_reply(q, Rcode::ServFail, out), Status::ServFail, None)
            }
        }
    }

    /// Makes the upstream reply this client's: its ID, its question case, and an OPT only if
    /// it sent one, advertising our size (SPEC-pipeline §4). `false` if it's malformed.
    fn adjust(&self, q: &QueryView<'_>, out: &mut Vec<u8>) -> bool {
        let opt_ok = match q.edns() {
            None => strip_opt(out).is_ok(),
            Some(_) => set_opt_payload(out, self.payload_size).is_ok(),
        };
        opt_ok && patch_id(out, q.header().id) && restore_question_case(out, q)
    }
}

impl<R: Resolve, S: QueryEventSink> Handler for Pipeline<R, S> {
    async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome {
        let start = Instant::now();
        let (outcome, status, upstream) = self.answer(req, out).await;
        let rcode = match outcome {
            Outcome::Reply => out.get(3).map_or(0, |b| b & 0x0f),
            Outcome::Drop => 0,
        };
        self.sink.record(&QueryEvent {
            client: req.client.ip(),
            qname: req.query.qname(),
            qtype: req.query.qtype(),
            protocol: req.protocol,
            status,
            rcode,
            upstream,
            duration: start.elapsed(),
        });
        outcome
    }
}

/// The cache's clock: tokio's, so a paused test clock ages entries.
fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// An error reply to `q`, or a drop if it can't be written (only BADVERS can fail).
fn error_reply(q: &QueryView<'_>, rcode: Rcode, out: &mut Vec<u8>) -> Outcome {
    match write_error_response(q, rcode, out) {
        Ok(()) => Outcome::Reply,
        Err(_) => Outcome::Drop,
    }
}
