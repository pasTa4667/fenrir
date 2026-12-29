//! Requests and responses, shared by the daemon and the CLI. The store's rows are the JSON types.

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
    /// The managed state, for every `list` command.
    State(Reply<Managed>),
    /// Change it; answers whether anything changed.
    Edit(Edit, Reply<bool>),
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
