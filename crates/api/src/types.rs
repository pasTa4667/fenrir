//! Requests and responses, shared by the daemon and the CLI. The store's rows are the JSON types.

use std::net::IpAddr;

use fenrir_store::Managed;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

/// One change to the managed state (SPEC-api §3). `Set…` adds or changes; `Remove…` of something
/// missing is fine. Group memberships are bit masks, as in the store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
#[allow(missing_docs, reason = "the fields are the store's columns")]
pub enum Edit {
    /// Manual rule; `kind` as in SPEC-store: exact allow/deny 0/1, regex allow/deny 2/3.
    SetRule {
        kind: u8,
        name: String,
        groups: u64,
    },
    RemoveRule {
        kind: u8,
        name: String,
    },
    /// Subscribe to a URL, or change the groups of one that's already there.
    AddAdlist {
        source: String,
        allow: bool,
        groups: u64,
    },
    SetAdlist {
        id: u16,
        enabled: bool,
    },
    RemoveAdlist {
        id: u16,
    },
    /// `id: None` finds the group by name, or creates it.
    SetGroup {
        id: Option<u8>,
        name: String,
        enabled: bool,
    },
    RemoveGroup {
        id: u8,
    },
    SetClient {
        network: String,
        groups: u64,
    },
    RemoveClient {
        network: String,
    },
    AddRecord {
        name: String,
        rrtype: u16,
        value: String,
        ttl: u32,
    },
    RemoveRecord {
        id: u32,
    },
    /// `servers` is newline-separated `ip:port`, as in SPEC-store.
    SetRoute {
        suffix: String,
        servers: String,
    },
    RemoveRoute {
        suffix: String,
    },
}

/// Where the answer to a [`Request`] goes.
pub type Reply<T> = oneshot::Sender<Result<T, Error>>;

/// What the API asks the daemon.
#[derive(Debug)]
pub enum Request {
    /// The overview.
    Status(Reply<Status>),
    /// The managed state, for every `list` command.
    State(Reply<Managed>),
    /// Change it; answers whether anything changed.
    Edit(Edit, Reply<bool>),
    /// Start a gravity update, or join the one that's coming; answers its number ([`Gravity::run`]).
    Gravity(Reply<u64>),
    /// What would happen to a query, and why.
    Explain(Question, Reply<Explanation>),
}

/// A query to explain (SPEC-api §5).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    /// Domain name.
    pub name: String,
    /// Record type number.
    pub qtype: u16,
    /// Who asks; `None` = a client that's in no group but the default one.
    pub client: Option<IpAddr>,
}

/// The policy's decision on a [`Question`].
#[derive(Debug, Serialize, Deserialize)]
pub struct Explanation {
    /// Blocked, or resolved normally.
    pub blocked: bool,
    /// Which step decided (SPEC §1.2).
    pub reason: String,
    /// The rule or the adlists behind it.
    pub rules: Vec<String>,
}

/// The overview behind `fenrir status` (SPEC-api §4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Fenrir's version.
    pub version: String,
    /// Seconds since the start.
    pub uptime_secs: u64,
    /// Blocking on, off or paused.
    pub blocking: Blocking,
    /// Blocklists and their last update.
    pub gravity: Gravity,
    /// Queries since the start, by status code ([`STATUSES`]).
    pub queries: [u64; 11],
    /// Most asked names.
    pub top_domains: Vec<Top>,
    /// Most blocked names.
    pub top_blocked: Vec<Top>,
    /// Clients that ask the most.
    pub top_clients: Vec<Top>,
    /// Events the query log lost.
    pub log_dropped: u64,
    /// Every upstream, default ones first.
    pub upstreams: Vec<Upstream>,
}

/// The query log's status codes in words (SPEC-query-log).
pub const STATUSES: [&str; 11] = [
    "forwarded",
    "cached",
    "blocked (list)",
    "blocked (name)",
    "blocked (regex)",
    "blocked (special)",
    "local",
    "blocked (CNAME)",
    "not implemented",
    "refused",
    "failed",
];

/// One entry of a top list. The count is an estimate, at most `error` too high.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(missing_docs, reason = "described above")]
pub struct Top {
    pub name: String,
    pub count: u64,
    pub error: u64,
}

/// One upstream server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upstream {
    /// As in the config.
    pub address: String,
    /// Smoothed round-trip time; `None` before the first answer.
    pub rtt_ms: Option<u64>,
    /// `false` while it's skipped after failures.
    pub healthy: bool,
}

/// Whether blocking is on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blocking {
    /// On or off.
    pub enabled: bool,
    /// For how many seconds, until the config applies again; `None` = no limit.
    pub for_secs: Option<u64>,
}

/// The active gravity and the last update.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gravity {
    /// Names in the active gravity.
    pub entries: usize,
    /// An update is running.
    pub running: bool,
    /// Number of the last finished update since the start; 0 = none yet.
    pub run: u64,
    /// Why the last update failed as a whole, if it did.
    pub error: Option<String>,
    /// How each enabled list fared in it.
    pub lists: Vec<ListResult>,
}

/// How one list fared in an update (SPEC-gravity, "Failing lists").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListResult {
    /// The adlist's ID.
    pub id: u16,
    /// Its URL or file.
    pub source: String,
    /// What went into the new gravity.
    pub outcome: Outcome,
    /// Why the download failed, for `Stale` and `Skipped`.
    pub error: Option<String>,
}

/// What an update used for one list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A new version.
    Updated,
    /// The saved copy, which is still current.
    Unchanged,
    /// The saved copy, because the download or its content was bad.
    Stale,
    /// Nothing: the same, but there's no saved copy.
    Skipped,
}

/// Why a request was refused: an HTTP status and a text for humans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// 400 invalid, 404 unknown, 409 conflict, 503 busy (SPEC-api §2).
    pub status: u16,
    /// Shown by the CLI as it is.
    pub message: String,
}

impl Error {
    /// An error with `status` and `message`.
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}
