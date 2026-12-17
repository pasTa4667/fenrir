//! The handler shared by the listener tests.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    dead_code,
    reason = "test helpers: a panic is a failed test; each test binary uses a subset"
)]

use std::cell::Cell;
use std::net::IpAddr;
use std::rc::Rc;

use fenrir_dns_server::{Handler, Outcome, Protocol, Request};
use fenrir_dns_wire::{Rcode, write_error_response};
use tokio::sync::Notify;

/// Shared with the test: counts calls, and lets `slow.test` block until released.
#[derive(Default)]
pub struct State {
    pub calls: Cell<u32>,
    pub started: Notify,
    pub release: Notify,
    /// How the last query arrived.
    pub protocol: Cell<Option<Protocol>>,
    /// The address the last query arrived on (`Request.local`).
    pub local: Cell<Option<IpAddr>>,
}

/// Answers NOERROR, except: `drop.test` → Drop, `short.test` → a 4-byte reply, `slow.test`
/// waits for `release`, `big<N>.test` → an N-byte reply.
pub struct TestHandler(pub Rc<State>);

impl Handler for TestHandler {
    async fn handle(&self, req: &Request<'_>, out: &mut Vec<u8>) -> Outcome {
        self.0.calls.set(self.0.calls.get() + 1);
        self.0.protocol.set(Some(req.protocol));
        self.0.local.set(Some(req.local));
        match req.query.qname().as_str() {
            "drop.test" => return Outcome::Drop,
            "short.test" => {
                out.extend_from_slice(&[0; 4]);
                return Outcome::Reply;
            }
            "slow.test" => {
                self.0.started.notify_one();
                self.0.release.notified().await;
            }
            name => {
                if let Some(size) = name
                    .strip_prefix("big")
                    .and_then(|n| n.strip_suffix(".test"))
                {
                    reply_of_size(req, size.parse().unwrap(), out);
                    return Outcome::Reply;
                }
            }
        }
        write_error_response(&req.query, Rcode::NoError, out).unwrap();
        Outcome::Reply
    }
}

/// A NOERROR reply of exactly `size` bytes: header, question, one TXT answer.
pub fn reply_of_size(req: &Request<'_>, size: usize, out: &mut Vec<u8>) {
    write_error_response(&req.query, Rcode::NoError, out).unwrap();
    out.truncate(req.query.question_end()); // drop any OPT: answers come first
    out[7] = 1; // ANCOUNT
    out[11] = 0; // ARCOUNT
    let rdlen = size - out.len() - 12;
    out.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
    out.extend_from_slice(&u16::try_from(rdlen).unwrap().to_be_bytes());
    let mut left = rdlen;
    while left > 0 {
        let chunk = (left - 1).min(255);
        out.push(u8::try_from(chunk).unwrap());
        out.extend(std::iter::repeat_n(b'x', chunk));
        left -= chunk + 1;
    }
    assert_eq!(out.len(), size);
}
