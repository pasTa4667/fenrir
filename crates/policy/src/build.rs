//! Building a [`PolicySnapshot`] and checking every entry once, off the hot path
//! (SPEC-policy §6).

use std::collections::HashSet;
use std::sync::Arc;

use fenrir_blocklist::{AdlistSet, Blocklist};
use fenrir_dns_wire::{NameBuf, TextNameError};

use crate::snapshot::PolicySnapshot;

/// An entry the builder can't accept. Each variant names the offending entry.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// A list entry isn't a valid domain name.
    #[error("invalid domain {entry:?}: {reason}")]
    BadDomain {
        /// The entry as given.
        entry: String,
        /// What's wrong with it.
        reason: TextNameError,
    },
}

/// Collects rules, then builds a snapshot. Starts with no lists and no gravity.
#[derive(Debug, Default)]
pub struct PolicyBuilder {
    exact_allow: HashSet<Box<str>>,
    exact_deny: HashSet<Box<str>>,
    gravity: Option<(Arc<Blocklist>, AdlistSet, AdlistSet)>,
}

impl PolicyBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a name to the exact allowlist (normalized: lowercase, no trailing dot).
    pub fn allow_exact(&mut self, name: &str) -> Result<&mut Self, PolicyError> {
        let name = normalize(name)?;
        self.exact_allow.insert(name);
        Ok(self)
    }

    /// Adds a name to the exact denylist (normalized: lowercase, no trailing dot).
    pub fn deny_exact(&mut self, name: &str) -> Result<&mut Self, PolicyError> {
        let name = normalize(name)?;
        self.exact_deny.insert(name);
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

    /// Builds the snapshot.
    pub fn build(&self) -> Result<PolicySnapshot, PolicyError> {
        let (gravity, block_mask, allow_mask) = self.gravity.clone().unwrap_or_else(|| {
            (
                Arc::new(Blocklist::empty()),
                AdlistSet::EMPTY,
                AdlistSet::EMPTY,
            )
        });
        Ok(PolicySnapshot {
            exact_allow: self.exact_allow.clone(),
            exact_deny: self.exact_deny.clone(),
            gravity,
            block_mask,
            allow_mask,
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
