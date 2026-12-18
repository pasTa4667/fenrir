//! Source-IP groups and per-client adlist applicability; no trusted EDNS identity.
use crate::PolicyError;
use fenrir_blocklist::{AdlistId, AdlistSet, MAX_ADLISTS};
use std::net::IpAddr;

#[derive(Clone, Debug)]
struct Client {
    network: IpAddr,
    prefix: u8,
    groups: u64,
}
/// Immutable client/network assignments and stable adlist group masks.
#[derive(Clone, Debug)]
pub struct ClientGroups {
    enabled: u64,
    clients: Vec<Client>,
    adlists: Vec<(AdlistId, u64)>,
}
impl Default for ClientGroups {
    fn default() -> Self {
        Self::new(1)
    }
}
impl ClientGroups {
    /// Enabled group bits; bit 0 is the unknown client's default group.
    pub fn new(enabled: u64) -> Self {
        Self {
            enabled: enabled & i64::MAX as u64,
            clients: Vec::new(),
            adlists: Vec::new(),
        }
    }
    /// Add an exact address or CIDR; duplicate canonical prefixes are errors.
    pub fn client(&mut self, network: &str, groups: u64) -> Result<&mut Self, PolicyError> {
        let (address, prefix) = match network.split_once('/') {
            Some((a, p)) => (
                a,
                p.parse::<u8>()
                    .map_err(|_| PolicyError::Config("invalid client prefix"))?,
            ),
            None => (network, if network.contains(':') { 128 } else { 32 }),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| PolicyError::Config("invalid client address"))?;
        let canonical =
            mask(address, prefix).ok_or(PolicyError::Config("invalid client prefix"))?;
        if groups >> 63 != 0
            || self
                .clients
                .iter()
                .any(|c| c.network == canonical && c.prefix == prefix)
        {
            return Err(PolicyError::Config(
                "duplicate client or invalid group bits",
            ));
        }
        self.clients.push(Client {
            network: canonical,
            prefix,
            groups,
        });
        self.clients.sort_by_key(|c| std::cmp::Reverse(c.prefix));
        Ok(self)
    }
    /// Assign a stable adlist ID to groups, independent of allow/block source kind.
    pub fn adlist(&mut self, id: AdlistId, groups: u64) -> Result<&mut Self, PolicyError> {
        if id.0 >= MAX_ADLISTS || groups >> 63 != 0 || self.adlists.iter().any(|x| x.0 == id) {
            return Err(PolicyError::Config("invalid/duplicate adlist assignment"));
        }
        self.adlists.push((id, groups));
        Ok(self)
    }
    pub(crate) fn groups(&self, client: IpAddr) -> u64 {
        self.clients
            .iter()
            .find(|c| mask(client, c.prefix) == Some(c.network))
            .map_or(1, |c| c.groups)
            & self.enabled
    }
    pub(crate) fn lists(&self, client: IpAddr) -> AdlistSet {
        let groups = self.groups(client);
        self.adlists
            .iter()
            .filter(|x| x.1 & groups != 0)
            .map(|x| x.0)
            .collect()
    }
}
fn mask(ip: IpAddr, prefix: u8) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(ip) if prefix <= 32 => Some(
            (u32::from(ip) & u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0))
                .to_be_bytes()
                .into(),
        ),
        IpAddr::V6(ip) if prefix <= 128 => Some(
            (u128::from(ip) & u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0))
                .to_be_bytes()
                .into(),
        ),
        _ => None,
    }
}
