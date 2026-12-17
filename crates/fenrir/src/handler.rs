//! The M1 hot path: parse → key → resolve → patch (SPEC-daemon §5). `pipeline` replaces it
//! in M2; all wire logic lives in dns-wire, so this is only glue.

use fenrir_dns_server::{Handler, Outcome, Request};
use fenrir_dns_wire::{QueryView, Rcode, patch_id, restore_question_case, write_error_response};
use fenrir_upstream::{Resolve, RouteId};
use tracing::{debug, trace};

/// Opcode QUERY, the only one we implement (RFC 1035 §4.1.1).
const OPCODE_QUERY: u8 = 0;
/// Zone transfer QTYPEs (RFC 5936, RFC 1995): never forwarded.
const QTYPE_IXFR: u16 = 251;
const QTYPE_AXFR: u16 = 252;

/// Answers every query through resolver `R`.
#[derive(Debug)]
pub struct ForwardHandler<R> {
    resolver: R,
}

impl<R: Resolve> ForwardHandler<R> {
    /// A handler that asks `resolver`.
    pub fn new(resolver: R) -> Self {
        Self { resolver }
    }
}

impl<R: Resolve> Handler for ForwardHandler<R> {
    async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome {
        let q = &req.query;
        if q.header().opcode != OPCODE_QUERY {
            return error_reply(q, Rcode::NotImp, out);
        }
        if matches!(q.qtype(), QTYPE_AXFR | QTYPE_IXFR) {
            return error_reply(q, Rcode::Refused, out);
        }
        match self.resolver.resolve(&q.key(), RouteId::DEFAULT, out).await {
            Ok(meta) => {
                // The reply carries the upstream query's ID and our lowercase question.
                if !patch_id(out, q.header().id) || !restore_question_case(out, q) {
                    debug!(
                        qname = q.qname().as_str(),
                        "upstream reply couldn't be adjusted"
                    );
                    return error_reply(q, Rcode::ServFail, out);
                }
                trace!(
                    qname = q.qname().as_str(),
                    qtype = q.qtype(),
                    upstream = meta.upstream,
                    rtt_us = u64::try_from(meta.rtt.as_micros()).unwrap_or(u64::MAX),
                    "forwarded"
                );
                Outcome::Reply
            }
            Err(error) => {
                debug!(qname = q.qname().as_str(), qtype = q.qtype(), %error, "resolve failed");
                error_reply(q, Rcode::ServFail, out)
            }
        }
    }
}

/// An error reply to `q`, or a drop if it can't be written (only BADVERS can fail).
fn error_reply(q: &QueryView<'_>, rcode: Rcode, out: &mut Vec<u8>) -> Outcome {
    match write_error_response(q, rcode, out) {
        Ok(()) => Outcome::Reply,
        Err(_) => Outcome::Drop,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::time::Duration;

    use fenrir_dns_server::Protocol;
    use fenrir_dns_wire::QueryKey;
    use fenrir_testkit::QueryBuilder;
    use fenrir_upstream::{ResolveError, ResolveMeta};
    use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};

    use super::*;

    /// A resolver that returns a fixed result and counts calls.
    struct Fake {
        reply: Result<Vec<u8>, ResolveError>,
        calls: Cell<u32>,
    }

    impl Resolve for Fake {
        async fn resolve(
            &self,
            _key: &QueryKey,
            _route: RouteId,
            out: &mut Vec<u8>,
        ) -> Result<ResolveMeta, ResolveError> {
            self.calls.set(self.calls.get() + 1);
            out.clear();
            let bytes = self.reply.as_ref().map_err(|e| *e)?;
            out.extend_from_slice(bytes);
            Ok(ResolveMeta {
                upstream: 0,
                rtt: Duration::from_millis(1),
            })
        }
    }

    /// An upstream-style reply: ID 0x9999, lowercase question `name`, one A record.
    fn upstream_reply(name: &str) -> Vec<u8> {
        let name = Name::from_ascii(name).unwrap();
        let mut m = Message::response(0x9999, OpCode::Query);
        m.add_query(Query::query(name.clone(), RecordType::A));
        m.add_answer(Record::from_rdata(
            name,
            300,
            RData::A(A::new(192, 0, 2, 1)),
        ));
        m.to_vec().unwrap()
    }

    /// Handles `packet` with `fake`; returns the outcome, the decoded reply and the
    /// number of resolver calls.
    async fn handle(fake: Fake, packet: &[u8]) -> (Outcome, Message, u32) {
        let handler = ForwardHandler::new(fake);
        let req = Request {
            query: QueryView::parse(packet).unwrap(),
            client: "127.0.0.1:5353".parse().unwrap(),
            local: "127.0.0.1".parse().unwrap(),
            protocol: Protocol::Udp,
        };
        let mut out = Vec::new();
        let outcome = handler.handle(&req, &mut out).await;
        let calls = handler.resolver.calls.get();
        (outcome, Message::from_vec(&out).unwrap(), calls)
    }

    fn fake(reply: Result<Vec<u8>, ResolveError>) -> Fake {
        Fake {
            reply,
            calls: Cell::new(0),
        }
    }

    #[tokio::test(flavor = "local")]
    async fn handler_forwards_with_client_id_and_case() {
        let f = fake(Ok(upstream_reply("example.com.")));
        let q = QueryBuilder::new("ExAmple.COM", 1).id(0x1a2b).build();
        let (outcome, m, calls) = handle(f, &q).await;
        assert_eq!(outcome, Outcome::Reply);
        assert_eq!(m.metadata.id, 0x1a2b);
        assert_eq!(m.queries[0].name().to_ascii(), "ExAmple.COM.");
        assert_eq!(m.answers[0].data, RData::A(A::new(192, 0, 2, 1)));
        assert_eq!(calls, 1);
    }

    #[tokio::test(flavor = "local")]
    async fn handler_notimp_for_other_opcodes() {
        let f = fake(Ok(upstream_reply("example.com.")));
        let mut q = QueryBuilder::new("example.com", 6).id(7).build();
        q[2] = (4 << 3) | (q[2] & 0x87); // opcode NOTIFY
        let (outcome, m, calls) = handle(f, &q).await;
        assert_eq!(outcome, Outcome::Reply);
        assert_eq!(m.metadata.response_code, ResponseCode::NotImp);
        assert_eq!((m.metadata.id, calls), (7, 0));
    }

    #[tokio::test(flavor = "local")]
    async fn handler_refuses_zone_transfers() {
        for qtype in [251, 252] {
            let f = fake(Ok(upstream_reply("example.com.")));
            let (_, m, calls) = handle(f, &QueryBuilder::new("example.com", qtype).build()).await;
            assert_eq!(m.metadata.response_code, ResponseCode::Refused, "{qtype}");
            assert_eq!(calls, 0);
        }
    }

    #[tokio::test(flavor = "local")]
    async fn handler_servfail_on_resolve_errors() {
        for error in [
            ResolveError::Timeout,
            ResolveError::AllFailed,
            ResolveError::Overloaded,
        ] {
            let f = fake(Err(error));
            let q = QueryBuilder::new("example.com", 1).id(9).build();
            let (outcome, m, _) = handle(f, &q).await;
            assert_eq!(outcome, Outcome::Reply);
            assert_eq!(m.metadata.response_code, ResponseCode::ServFail, "{error}");
            assert_eq!(m.metadata.id, 9);
            assert!(m.answers.is_empty());
        }
    }

    #[tokio::test(flavor = "local")]
    async fn handler_servfail_when_reply_question_differs() {
        let f = fake(Ok(upstream_reply("example.org.")));
        let q = QueryBuilder::new("example.com", 1).id(9).build();
        let (_, m, _) = handle(f, &q).await;
        assert_eq!(m.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(m.queries[0].name().to_ascii(), "example.com.");
    }
}
