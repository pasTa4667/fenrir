//! Test helpers shared by Fenrir's crates. Dev-only: no production crate depends on it.
//!
//! - [`QueryBuilder`] / [`query_bytes`]: client queries.
//! - [`FakeUpstream`]: a scriptable upstream DNS server on loopback.
//! - [`FakeDoh`]: the same over HTTPS.
//! - [`CountingAllocator`]: counts heap allocations, for the zero-allocation tests.
//!
//! Packets are built with hickory-proto, an independent encoder, so a test never checks our
//! wire code against itself.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a panic here is a failed test, never a crash on input"
)]

mod alloc;
mod fake_doh;
mod fake_upstream;

pub use alloc::{CountingAllocator, allocations, allocations_during};
pub use fake_doh::{Cert, DohScript, FakeDoh};
pub use fake_upstream::{FakeUpstream, Received, Script};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};

/// Builds a DNS query (RFC 1035 §4.1). Defaults: ID 0x1234, RD=1, CD=0, no EDNS.
#[derive(Clone, Debug)]
pub struct QueryBuilder {
    id: u16,
    name: String,
    qtype: u16,
    cd: bool,
    edns: Option<(u16, bool)>,
}

impl QueryBuilder {
    /// A query for `name` (dotted text) and numeric `qtype`.
    pub fn new(name: &str, qtype: u16) -> Self {
        Self {
            id: 0x1234,
            name: name.to_owned(),
            qtype,
            cd: false,
            edns: None,
        }
    }

    /// Sets the transaction ID.
    pub fn id(mut self, id: u16) -> Self {
        self.id = id;
        self
    }

    /// Sets the checking-disabled bit (RFC 4035 §3.2.2).
    pub fn cd(mut self, cd: bool) -> Self {
        self.cd = cd;
        self
    }

    /// Adds an OPT record (RFC 6891) advertising `size` (raised to 512 by hickory) and DO.
    pub fn edns(mut self, size: u16, dnssec_ok: bool) -> Self {
        self.edns = Some((size, dnssec_ok));
        self
    }

    /// Encodes the query.
    pub fn build(self) -> Vec<u8> {
        let mut m = Message::new(self.id, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.metadata.checking_disabled = self.cd;
        let name = Name::from_ascii(&self.name).unwrap();
        m.add_query(Query::query(name, RecordType::from(self.qtype)));
        if let Some((size, dnssec_ok)) = self.edns {
            let mut e = Edns::new();
            e.set_max_payload(size).set_dnssec_ok(dnssec_ok);
            m.set_edns(e);
        }
        m.to_vec().unwrap()
    }
}

/// `QueryBuilder::new(name, qtype).build()`.
pub fn query_bytes(name: &str, qtype: u16) -> Vec<u8> {
    QueryBuilder::new(name, qtype).build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_decodable_query() {
        let bytes = QueryBuilder::new("Example.com", 28).id(7).cd(true).build();
        let m = Message::from_vec(&bytes).unwrap();
        assert_eq!(m.metadata.id, 7);
        assert!(m.metadata.recursion_desired && m.metadata.checking_disabled);
        assert_eq!(m.queries[0].query_type(), RecordType::AAAA);
        assert_eq!(m.queries[0].name().to_ascii(), "Example.com.");
        assert!(m.edns.is_none());
    }

    #[test]
    fn builds_an_edns_query() {
        let m = Message::from_vec(&QueryBuilder::new("a", 1).edns(1232, true).build()).unwrap();
        let edns = m.edns.unwrap();
        assert_eq!((edns.max_payload(), edns.flags().dnssec_ok), (1232, true));
    }
}
