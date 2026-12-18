//! The blocking decision: forward a query, or answer it as blocked, and why.
//!
//! A DNS sinkhole decides per query, from the name alone (and, from M4, the client), whether
//! to resolve it normally or to answer locally with a "nothing here" reply. The rules are
//! Pi-hole's, as verified against FTL v6.9 (SPEC §1.2, D1): manual allow entries beat
//! everything, then special domains, manual deny entries, allowlist subscriptions
//! ("antigravity"), subscribed blocklists ("gravity") and finally deny regexes.
//!
//! All rules live in one immutable [`PolicySnapshot`], built off the hot path by
//! [`PolicyBuilder`] and swapped in atomically (`ArcSwap`, ARCHITECTURE §3.1). A decision
//! reads the snapshot without locks, I/O or allocation. The contract is `SPEC-policy.md`.

mod build;
mod groups;
mod local;
pub use groups::ClientGroups;
mod regex;
mod reply;
mod snapshot;
mod special;

pub use build::{PolicyBuilder, PolicyError};
pub use reply::{BlockingMode, EdeSetting, ReplySettings};
pub use snapshot::{BlockReason, Decision, ForwardReason, PolicySnapshot};
pub use special::{SpecialDomain, SpecialDomains};
