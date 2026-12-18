//! Building a [`PolicySnapshot`] and checking every entry once, off the hot path
//! (SPEC-policy §6).

use std::collections::HashMap;
use std::sync::Arc;

use fenrir_blocklist::{AdlistSet, Blocklist};
use fenrir_dns_wire::{NameBuf, TextNameError};

use crate::regex::{MAX_PATTERNS, RegexList, check};
use crate::reply::ReplySettings;
use crate::snapshot::PolicySnapshot;
use crate::special::SpecialDomains;

/// An entry the builder can't accept. Each variant names the offending entry.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// A group/client/local/route configuration is inconsistent.
    #[error("invalid policy configuration: {0}")]
    Config(&'static str),
    /// A list entry isn't a valid domain name.
    #[error("invalid domain {entry:?}: {reason}")]
    BadDomain {
        /// The entry as given.
        entry: String,
        /// What's wrong with it.
        reason: TextNameError,
    },
    /// A regex entry doesn't compile (syntax, or too large on its own).
    #[error("invalid regex {entry:?}: {reason}")]
    BadRegex {
        /// The entry as given.
        entry: String,
        /// The regex crate's message.
        reason: String,
    },
    /// A regex entry uses a back-reference (`\1`…`\9`), which Rust's `regex` doesn't have.
    #[error("regex {entry:?} uses a back-reference, which isn't supported")]
    BackReference {
        /// The entry as given.
        entry: String,
    },
    /// A regex entry has FTL options (`;querytype=`, `;invert`, `;reply=`).
    #[error("regex {entry:?} has a ';' option; FTL regex options are planned for M4")]
    RegexOption {
        /// The entry as given.
        entry: String,
    },
    /// A regex list has more entries than the limit.
    #[error("{count} {list} regexes, at most {max} are supported", max = MAX_PATTERNS)]
    TooManyRegexes {
        /// `"allow"` or `"deny"`.
        list: &'static str,
        /// How many were given.
        count: usize,
    },
    /// A regex list compiles to more than the size limit.
    #[error("the {list} regexes together exceed the compiled size limit")]
    RegexTooBig {
        /// `"allow"` or `"deny"`.
        list: &'static str,
    },
}

/// Collects rules, then builds a snapshot. Starts enabled, with no lists, no gravity, every
/// special domain on and Pi-hole's reply defaults.
#[derive(Debug)]
pub struct PolicyBuilder {
    enabled: bool,
    groups: Option<crate::ClientGroups>,
    locals: Vec<fenrir_dns_wire::LocalRecord>,
    routes: Vec<(NameBuf, u16)>,
    exact_allow: HashMap<Box<str>, u64>,
    exact_deny: HashMap<Box<str>, u64>,
    regex_allow: Vec<String>,
    regex_deny: Vec<String>,
    regex_allow_groups: Vec<u64>,
    regex_deny_groups: Vec<u64>,
    gravity: Option<(Arc<Blocklist>, AdlistSet, AdlistSet)>,
    special: SpecialDomains,
    reply: ReplySettings,
}

impl Default for PolicyBuilder {
    fn default() -> Self {
        Self {
            enabled: true,
            groups: None,
            locals: Vec::new(),
            routes: Vec::new(),
            exact_allow: HashMap::new(),
            exact_deny: HashMap::new(),
            regex_allow: Vec::new(),
            regex_deny: Vec::new(),
            regex_allow_groups: Vec::new(),
            regex_deny_groups: Vec::new(),
            gravity: None,
            special: SpecialDomains::default(),
            reply: ReplySettings::default(),
        }
    }
}

impl PolicyBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Switches blocking on or off. Off forwards everything, special domains included.
    pub fn enabled(&mut self, on: bool) -> &mut Self {
        self.enabled = on;
        self
    }

    /// Sets which special domains are active.
    pub fn special(&mut self, special: SpecialDomains) -> &mut Self {
        self.special = special;
        self
    }

    /// Sets the blocking mode and the reply details.
    pub fn reply(&mut self, reply: ReplySettings) -> &mut Self {
        self.reply = reply;
        self
    }

    /// Adds a name to the exact allowlist (normalized: lowercase, no trailing dot).
    pub fn allow_exact(&mut self, name: &str) -> Result<&mut Self, PolicyError> {
        let name = normalize(name)?;
        self.exact_allow
            .entry(name)
            .and_modify(|g| *g |= 1)
            .or_insert(1);
        Ok(self)
    }

    /// Adds a name to the exact denylist (normalized: lowercase, no trailing dot).
    pub fn deny_exact(&mut self, name: &str) -> Result<&mut Self, PolicyError> {
        let name = normalize(name)?;
        self.exact_deny
            .entry(name)
            .and_modify(|g| *g |= 1)
            .or_insert(1);
        Ok(self)
    }

    /// Appends a pattern to the regex allowlist (case-insensitive; list order is kept).
    pub fn allow_regex(&mut self, pattern: &str) -> Result<&mut Self, PolicyError> {
        check(pattern)?;
        self.regex_allow.push(pattern.to_owned());
        self.regex_allow_groups.push(1);
        Ok(self)
    }

    /// Appends a pattern to the regex denylist (case-insensitive; list order is kept).
    pub fn deny_regex(&mut self, pattern: &str) -> Result<&mut Self, PolicyError> {
        check(pattern)?;
        self.regex_deny.push(pattern.to_owned());
        self.regex_deny_groups.push(1);
        Ok(self)
    }

    /// Sets gravity: the compiled adlists, which of them are blocklists (`block`) and which
    /// are allowlist subscriptions (`allow`).
    pub fn gravity(
        &mut self,
        list: Arc<Blocklist>,
        block: AdlistSet,
        allow: AdlistSet,
    ) -> &mut Self {
        self.gravity = Some((list, block, allow));
        self
    }

    /// Set source-IP client groups and adlist assignments (otherwise M2 global behavior).
    pub fn client_groups(&mut self, groups: crate::ClientGroups) -> &mut Self {
        self.groups = Some(groups);
        self
    }

    /// Add a store manual entry: exact allow/deny=0/1, regex allow/deny=2/3.
    pub fn manual(&mut self, kind: u8, name: &str, groups: u64) -> Result<&mut Self, PolicyError> {
        if groups >> 63 != 0 {
            return Err(PolicyError::Config("invalid group bits"));
        }
        match kind {
            0 | 1 => {
                let name = normalize(name)?;
                let map = if kind == 0 {
                    &mut self.exact_allow
                } else {
                    &mut self.exact_deny
                };
                map.entry(name)
                    .and_modify(|g| *g |= groups)
                    .or_insert(groups);
            }
            2 | 3 => {
                check(name)?;
                let (patterns, masks) = if kind == 2 {
                    (&mut self.regex_allow, &mut self.regex_allow_groups)
                } else {
                    (&mut self.regex_deny, &mut self.regex_deny_groups)
                };
                patterns.push(name.into());
                masks.push(groups);
            }
            _ => return Err(PolicyError::Config("invalid manual rule kind")),
        }
        Ok(self)
    }

    /// Add a typed local A/AAAA/CNAME/PTR record; full chain validation occurs in build.
    pub fn local(
        &mut self,
        owner: &str,
        rrtype: u16,
        value: &str,
        ttl: u32,
    ) -> Result<&mut Self, PolicyError> {
        use fenrir_dns_wire::{LocalData, LocalRecord};
        let name = NameBuf::from_text(owner).map_err(|reason| PolicyError::BadDomain {
            entry: owner.into(),
            reason,
        })?;
        if ttl > 86400 || name.as_str().is_empty() {
            return Err(PolicyError::Config("invalid local record TTL/owner"));
        }
        let data = match rrtype {
            1 | 28 => {
                let ip: std::net::IpAddr = value
                    .parse()
                    .map_err(|_| PolicyError::Config("invalid local IP"))?;
                if (rrtype == 1) != ip.is_ipv4() {
                    return Err(PolicyError::Config("local address family mismatch"));
                }
                LocalData::Address(ip)
            }
            5 | 12 => {
                let target =
                    NameBuf::from_text(value).map_err(|reason| PolicyError::BadDomain {
                        entry: value.into(),
                        reason,
                    })?;
                if rrtype == 5 {
                    LocalData::Cname(target)
                } else {
                    LocalData::Ptr(target)
                }
            }
            _ => return Err(PolicyError::Config("unsupported local RR type")),
        };
        self.locals.push(LocalRecord { name, data, ttl });
        Ok(self)
    }

    /// Add a conditional zone/reverse-zone route; longest suffix wins.
    pub fn route(&mut self, suffix: &str, id: u16) -> Result<&mut Self, PolicyError> {
        let name = NameBuf::from_text(suffix).map_err(|reason| PolicyError::BadDomain {
            entry: suffix.into(),
            reason,
        })?;
        if id == 0
            || id > 255
            || name.as_str().is_empty()
            || self.routes.iter().any(|r| r.0 == name)
        {
            return Err(PolicyError::Config("invalid or duplicate route"));
        }
        self.routes.push((name, id));
        self.routes
            .sort_by_key(|r| std::cmp::Reverse(r.0.as_str().len()));
        Ok(self)
    }
    /// Builds the snapshot, compiling the regex lists.
    pub fn build(&self) -> Result<PolicySnapshot, PolicyError> {
        let (gravity, block_mask, allow_mask) = self.gravity.clone().unwrap_or_else(|| {
            (
                Arc::new(Blocklist::empty()),
                AdlistSet::EMPTY,
                AdlistSet::EMPTY,
            )
        });
        Ok(PolicySnapshot {
            enabled: self.enabled,
            groups: self.groups.clone(),
            locals: crate::local::LocalRecords::compile(&self.locals)?,
            routes: self.routes.clone(),
            exact_allow: self.exact_allow.clone(),
            exact_deny: self.exact_deny.clone(),
            regex_allow: RegexList::compile("allow", &self.regex_allow)?,
            regex_deny: RegexList::compile("deny", &self.regex_deny)?,
            regex_allow_groups: self.regex_allow_groups.clone(),
            regex_deny_groups: self.regex_deny_groups.clone(),
            gravity,
            block_mask,
            allow_mask,
            special: self.special,
            reply: self.reply,
        })
    }
}

fn normalize(entry: &str) -> Result<Box<str>, PolicyError> {
    NameBuf::from_text(entry)
        .map(|n| n.as_str().into())
        .map_err(|reason| PolicyError::BadDomain {
            entry: entry.to_owned(),
            reason,
        })
}
