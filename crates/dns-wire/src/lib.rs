//! DNS wire format for Fenrir's hot path.
//!
//! A DNS message (RFC 1035 §4.1) is a 12-byte header followed by four sections: question,
//! answer, authority and additional. A forwarder or sinkhole only needs the header and the
//! question to decide what to do, so this crate reads just those, borrowing from the packet
//! instead of decoding it into owned structures. Everything else stays raw bytes.
//!
//! Every byte comes from the network and may be hostile: lengths are bounds-checked,
//! compression pointers are limited, and malformed input is an error, never a panic.
//! The parser design is specified in `SPEC-dns-wire.md` (ADR-004).

// Network data must never be indexed without a bounds check (SPEC.md §8).
#![deny(clippy::indexing_slicing)]

mod blocked;
mod cname;
pub use cname::{CnameChain, cname_chain};
mod local;
pub use local::{LocalData, LocalRecord, write_local};
mod edns;
mod header;
mod key;
mod name;
mod query;
mod reply;
mod request;
mod response;
mod rr;

pub use blocked::{BlockedAnswer, BlockedReply, EDE_BLOCKED, Ede, write_blocked};
pub use edns::Edns;
pub use header::{Header, ParseError};
pub use key::QueryKey;
pub use name::{NameBuf, NameError, TextNameError};
pub use query::QueryView;
pub use reply::{ReplyInfo, addresses, age_ttls, walk_reply};
pub use request::{write_padded_query, write_query};
pub use response::{
    Rcode, WriteError, patch_id, response_matches, restore_question_case, set_opt_payload,
    strip_opt, strip_padding, write_error_response, write_formerr, write_truncated,
};
