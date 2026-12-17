//! The immutable decision snapshot (SPEC-policy §2, §3).

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use fenrir_blocklist::{AdlistSet, Blocklist};
use fenrir_dns_wire::NameBuf;

use crate::regex::RegexList;

/// What to do with a query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Resolve it normally.
    Forward(ForwardReason),
    /// Answer it locally as blocked (`PolicySnapshot::blocked_answer` picks the reply).
    Block(BlockReason),
}

/// Why a query is forwarded (for stats and logs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardReason {
    /// The exact allowlist has the name.
    ExactAllow,
    /// A pattern of the regex allowlist matched; its index in list order.
    RegexAllow(u32),
    /// An allowlist subscription (an adlist of type allow) has the name.
    Antigravity,
    /// No list has the name.
    NotListed,
}

/// Why a query is blocked; also selects the EDE text (SPEC §1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockReason {
    /// The exact denylist has the name.
    ExactDeny,
    /// A subscribed blocklist (gravity) has the name.
    Gravity,
    /// A pattern of the regex denylist matched; its index in list order.
    RegexDeny(u32),
}

impl BlockReason {
    /// The Extended DNS Error text (RFC 8914 EXTRA-TEXT) Pi-hole uses for this reason.
    pub fn ede_text(self) -> &'static str {
        match self {
            Self::ExactDeny => "denylist",
            Self::Gravity => "gravity",
            Self::RegexDeny(_) => "regex",
        }
    }
}

/// Every rule needed to decide a query, frozen. Cheap to share (`Arc`), never mutated.
#[derive(Debug)]
pub struct PolicySnapshot {
    pub(crate) exact_allow: HashSet<Box<str>>,
    pub(crate) exact_deny: HashSet<Box<str>>,
    pub(crate) regex_allow: RegexList,
    pub(crate) regex_deny: RegexList,
    /// Keeps the gravity file mapped for as long as any snapshot uses it.
    pub(crate) gravity: Arc<Blocklist>,
    /// Adlists of type block.
    pub(crate) block_mask: AdlistSet,
    /// Adlists of type allow ("antigravity", A4 option c).
    pub(crate) allow_mask: AdlistSet,
}

impl PolicySnapshot {
    /// Decides `qname` (SPEC-policy §2; the first matching step wins). `client` and `qtype`
    /// are unused until later steps need them. Never allocates.
    pub fn decide(&self, _client: IpAddr, qname: &NameBuf, _qtype: u16) -> Decision {
        let name = qname.as_str();
        if self.exact_allow.contains(name) {
            return Decision::Forward(ForwardReason::ExactAllow);
        }
        if let Some(i) = self.regex_allow.first_match(name) {
            return Decision::Forward(ForwardReason::RegexAllow(i));
        }
        if self.exact_deny.contains(name) {
            return Decision::Block(BlockReason::ExactDeny);
        }
        // M2: every adlist applies to every client (no groups before M4).
        let bits = self.gravity.lookup(name);
        if bits.intersects(&self.allow_mask) {
            return Decision::Forward(ForwardReason::Antigravity);
        }
        if bits.intersects(&self.block_mask) {
            return Decision::Block(BlockReason::Gravity);
        }
        if let Some(i) = self.regex_deny.first_match(name) {
            return Decision::Block(BlockReason::RegexDeny(i));
        }
        Decision::Forward(ForwardReason::NotListed)
    }
}
