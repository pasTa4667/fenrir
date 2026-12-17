//! How a blocked query is answered: the blocking modes (SPEC §1.2, SPEC-policy §4).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fenrir_dns_wire::{BlockedAnswer, EDE_BLOCKED, Ede};

use crate::snapshot::BlockReason;
use crate::special::SpecialDomain;

/// QTYPEs the modes treat specially (RFC 1035 §3.2.2–3, RFC 3596 §2.1).
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_ANY: u16 = 255;

/// Pi-hole's blocking modes. `Null` is the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BlockingMode {
    /// `0.0.0.0` for A, `::` for AAAA, both for ANY, NODATA otherwise.
    #[default]
    Null,
    /// The address the query arrived on (or a fixed one), NODATA otherwise.
    Ip,
    /// Like `Ip` for A; NODATA for everything else, AAAA and ANY included.
    IpNodataAaaa,
    /// NXDOMAIN for every type.
    NxDomain,
    /// NODATA for every type.
    NoData,
}

/// Whether blocked replies carry an Extended DNS Error (RFC 8914) and with what.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EdeSetting {
    /// No EDE option.
    None,
    /// INFO-CODE 15 alone.
    Code,
    /// INFO-CODE 15 and the reason's text (`gravity`, `denylist`, `regex`, `special`).
    #[default]
    Text,
}

/// Everything about the reply to a blocked query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplySettings {
    /// The blocking mode.
    pub mode: BlockingMode,
    /// IP modes: answer A with this instead of the arrival address.
    pub force4: Option<Ipv4Addr>,
    /// IP modes: answer AAAA with this instead of the arrival address.
    pub force6: Option<Ipv6Addr>,
    /// TTL of address records, in seconds.
    pub ttl: u32,
    /// The EDE setting.
    pub ede: EdeSetting,
}

impl Default for ReplySettings {
    /// Pi-hole's defaults: `NULL`, TTL 2 s, EDE with text.
    fn default() -> Self {
        Self {
            mode: BlockingMode::Null,
            force4: None,
            force6: None,
            ttl: 2,
            ede: EdeSetting::Text,
        }
    }
}

impl ReplySettings {
    /// The answer for a query blocked for `reason` that arrived on `local` (SPEC-policy §4).
    pub(crate) fn answer(&self, reason: BlockReason, qtype: u16, local: IpAddr) -> BlockedAnswer {
        match reason {
            BlockReason::Special(SpecialDomain::DesignatedResolver) => {
                return BlockedAnswer::NoData;
            }
            BlockReason::Special(_) => return BlockedAnswer::NxDomain,
            _ => {}
        }
        // The arrival address, if it's of the right family; NODATA if neither it nor a
        // fixed address is (SPEC-policy §4, family mismatch).
        let v4 = self.force4.or(match local {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(_) => None,
        });
        let v6 = self.force6.or(match local {
            IpAddr::V6(a) => Some(a),
            IpAddr::V4(_) => None,
        });
        let (null4, null6) = (Some(Ipv4Addr::UNSPECIFIED), Some(Ipv6Addr::UNSPECIFIED));
        let address = |v4, v6| BlockedAnswer::Address { v4, v6 };
        match (self.mode, qtype) {
            (BlockingMode::NxDomain, _) => BlockedAnswer::NxDomain,
            (BlockingMode::NoData, _) => BlockedAnswer::NoData,
            (BlockingMode::Null, TYPE_A) => address(null4, None),
            (BlockingMode::Null, TYPE_AAAA) => address(None, null6),
            (BlockingMode::Null, TYPE_ANY) => address(null4, null6),
            (BlockingMode::Ip | BlockingMode::IpNodataAaaa, TYPE_A) => address(v4, None),
            (BlockingMode::Ip, TYPE_AAAA) => address(None, v6),
            (BlockingMode::Ip, TYPE_ANY) => address(v4, v6),
            _ => BlockedAnswer::NoData,
        }
    }

    /// The EDE option for a reply blocked for `reason`, per the setting.
    pub fn ede_for(&self, reason: BlockReason) -> Option<Ede> {
        let text = match self.ede {
            EdeSetting::None => return None,
            EdeSetting::Code => "",
            EdeSetting::Text => reason.ede_text(),
        };
        Some(Ede {
            info_code: EDE_BLOCKED,
            text,
        })
    }
}
