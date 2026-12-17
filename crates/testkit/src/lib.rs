//! Test helpers shared by Fenrir's crates. Dev-only: no production crate depends on it.
//!
//! - [`QueryBuilder`] / [`query_bytes`]: client queries.
//! - [`FakeUpstream`]: a scriptable upstream DNS server on loopback.
//!
//! Packets are built with hickory-proto, an independent encoder, so a test never checks our
//! wire code against itself.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a panic here is a failed test, never a crash on input"
)]

mod fake_upstream;

pub use fake_upstream::{FakeUpstream, Received, Script};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};

/// Builds a DNS query (RFC 1035 §4.1). Defaults: ID 0x1234, RD=1, CD=0, no EDNS.
#[derive(Clone, Debug)]
pub struct QueryBuilder {
    id: u16,
    name: String,
    qtype: u16,
    cd: bool,
}

impl QueryBuilder {
    /// A query for `name` (dotted text) and numeric `qtype`.
    pub fn new(name: &str, qtype: u16) -> Self {
        Self {
            id: 0x1234,
            name: name.to_owned(),
            qtype,
            cd: false,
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

    /// Encodes the query.
    pub fn build(self) -> Vec<u8> {
        let mut m = Message::new(self.id, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.metadata.checking_disabled = self.cd;
        let name = Name::from_ascii(&self.name).unwrap();
        m.add_query(Query::query(name, RecordType::from(self.qtype)));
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
    }
}
