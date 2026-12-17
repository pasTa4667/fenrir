//! Admission rules every message passes before the handler (SPEC-dns-server §4).
//! Shared by UDP and (from M1.18) TCP; each transport decides how to drop.

use fenrir_dns_wire::{QueryView, write_formerr};

use crate::MAX_QUERY_LEN;
use crate::stats::{Stats, bump};

/// Header byte 2 carries QR in its top bit (RFC 1035 §4.1.1).
const QR_BYTE: usize = 2;
const QR_BIT: u8 = 0x80;
/// Length of the fixed DNS header.
const HEADER_LEN: usize = 12;

/// What to do with one message.
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived stack value; boxing the view would allocate per query"
)]
pub(crate) enum Admission<'a> {
    /// Stay silent (UDP) or close the connection (TCP).
    Drop,
    /// Send the server-generated reply now in `out`.
    Reply,
    /// A well-formed query for the handler.
    Handle(QueryView<'a>),
}

/// Applies rules 1, 2 and 5 of SPEC-dns-server §4. Writes a FORMERR into `out` when the
/// answer is [`Admission::Reply`].
pub(crate) fn admit<'a>(packet: &'a [u8], out: &mut Vec<u8>, stats: &Stats) -> Admission<'a> {
    if packet.len() < HEADER_LEN || packet.len() > MAX_QUERY_LEN {
        bump(&stats.short_or_oversize);
        return Admission::Drop;
    }
    // Answering a response could start a loop between two servers.
    if packet.get(QR_BYTE).is_some_and(|b| b & QR_BIT != 0) {
        bump(&stats.response_dropped);
        return Admission::Drop;
    }
    match QueryView::parse(packet) {
        Ok(query) => Admission::Handle(query),
        // FORMERR echoes at most the query's own header and question, so it can't amplify.
        Err(_) if write_formerr(packet, out) => {
            bump(&stats.formerr);
            Admission::Reply
        }
        Err(_) => Admission::Drop,
    }
}
