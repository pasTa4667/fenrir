//! The immutable decision snapshot (SPEC-policy §2, §3).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use fenrir_blocklist::{AdlistSet, Blocklist};
use fenrir_dns_wire::{BlockedAnswer, NameBuf};

use crate::regex::RegexList;
use crate::reply::ReplySettings;
use crate::special::{SpecialDomain, SpecialDomains};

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
    /// Blocking is switched off.
    Disabled,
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
    /// A special domain (SPEC §1.2) with its fixed reply.
    Special(SpecialDomain),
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
            Self::Special(_) => "special",
            Self::ExactDeny => "denylist",
            Self::Gravity => "gravity",
            Self::RegexDeny(_) => "regex",
        }
    }
}

/// Every rule needed to decide a query, frozen. Cheap to share (`Arc`), never mutated.
#[derive(Debug)]
pub struct PolicySnapshot {
    pub(crate) enabled: bool,
    pub(crate) groups: Option<crate::ClientGroups>,
    pub(crate) locals: crate::local::LocalRecords,
    pub(crate) routes: Vec<(NameBuf, u16)>,
    pub(crate) exact_allow: HashMap<Box<str>, u64>,
    pub(crate) exact_deny: HashMap<Box<str>, u64>,
    pub(crate) regex_allow: RegexList,
    pub(crate) regex_deny: RegexList,
    pub(crate) regex_allow_groups: Vec<u64>,
    pub(crate) regex_deny_groups: Vec<u64>,
    /// Keeps the gravity file mapped for as long as any snapshot uses it.
    pub(crate) gravity: Arc<Blocklist>,
    /// Adlists of type block.
    pub(crate) block_mask: AdlistSet,
    /// Adlists of type allow ("antigravity", A4 option c).
    pub(crate) allow_mask: AdlistSet,
    pub(crate) special: SpecialDomains,
    pub(crate) reply: ReplySettings,
}

impl PolicySnapshot {
    /// Decides `qname` (SPEC-policy §2; the first matching step wins). `client` is unused
    /// until M4's groups. Never allocates.
    pub fn decide(&self, client: IpAddr, qname: &NameBuf, qtype: u16) -> Decision {
        if !self.enabled {
            return Decision::Forward(ForwardReason::Disabled);
        }
        let name = qname.as_str();
        let groups = self.groups.as_ref().map_or(1, |g| g.groups(client));
        if self
            .exact_allow
            .get(name)
            .is_some_and(|mask| mask & groups != 0)
        {
            return Decision::Forward(ForwardReason::ExactAllow);
        }
        if let Some(i) = self
            .regex_allow
            .first_match(name, groups, &self.regex_allow_groups)
        {
            return Decision::Forward(ForwardReason::RegexAllow(i));
        }
        if let Some(special) = self.special.matching(name, qtype) {
            return Decision::Block(BlockReason::Special(special));
        }
        if self
            .exact_deny
            .get(name)
            .is_some_and(|mask| mask & groups != 0)
        {
            return Decision::Block(BlockReason::ExactDeny);
        }
        let bits = self.adlists(client, qname);
        if bits.intersects(&self.allow_mask) {
            return Decision::Forward(ForwardReason::Antigravity);
        }
        if bits.intersects(&self.block_mask) {
            return Decision::Block(BlockReason::Gravity);
        }
        if let Some(i) = self
            .regex_deny
            .first_match(name, groups, &self.regex_deny_groups)
        {
            return Decision::Block(BlockReason::RegexDeny(i));
        }
        Decision::Forward(ForwardReason::NotListed)
    }

    /// The adlists that contain `qname` and apply to `client`.
    pub fn adlists(&self, client: IpAddr, qname: &NameBuf) -> AdlistSet {
        let found = self.gravity.lookup(qname.as_str());
        let groups = self.groups.as_ref();
        groups.map_or(found, |groups| found & groups.lists(client))
    }

    /// The reply to a query blocked for `reason` (SPEC-policy §4): a special domain's fixed
    /// reply, or the blocking mode's answer for `qtype`. `local` is the address the query
    /// arrived on (`Request.local`), used by the IP modes. Never allocates.
    pub fn blocked_answer(&self, reason: BlockReason, qtype: u16, local: IpAddr) -> BlockedAnswer {
        self.reply.answer(reason, qtype, local)
    }

    /// Longest matching conditional suffix at a DNS label boundary (0 means default).
    pub fn route(&self, name: &NameBuf) -> u16 {
        let name = name.as_str();
        self.routes
            .iter()
            .find(|r| {
                name == r.0.as_str()
                    || name
                        .strip_suffix(r.0.as_str())
                        .is_some_and(|p| p.ends_with('.'))
            })
            .map_or(0, |r| r.1)
    }

    /// A known local owner's precompiled answer, including NODATA; never allocates.
    pub fn local(&self, name: &NameBuf, qtype: u16) -> Option<&[fenrir_dns_wire::LocalRecord]> {
        self.locals.get(name, qtype)
    }

    /// The reply settings (TTL, EDE) the blocked-reply writer needs.
    pub fn reply(&self) -> &ReplySettings {
        &self.reply
    }
}
