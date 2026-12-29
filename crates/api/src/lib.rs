//! The local HTTP API's contract (SPEC-api): what the CLI may ask a running daemon.
//!
//! The API is a thin shell. Every request becomes one [`Request`] on one bounded channel, and the
//! daemon's manager task, the only owner of the live state, answers it (SPEC-daemon §13.1).

mod server;
mod types;

pub use server::serve;
pub use types::{
    Blocking, Edit, Error, Explanation, Gravity, ListResult, Outcome, Question, Reply, Request,
    STATUSES, Status, Top, Upstream,
};
