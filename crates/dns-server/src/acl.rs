//! Who gets answers: loopback, the subnets the host has addresses in, and configured extra
//! networks (ADR-007). Everyone else gets REFUSED, so Fenrir can't be abused as an open
//! resolver for DNS amplification (SPEC §10).
//!
//! The host's subnets come from `getifaddrs`: each interface address with its netmask. A
//! changing IPv6 prefix is picked up lazily: when a client matches nothing, the interfaces
//! are re-read, at most once per 10 s, and the client is checked again. No polling timer.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use nix::sys::socket::SockaddrStorage;
use tokio::time::Instant;
use tracing::{debug, warn};

/// Minimum time between two interface reads triggered by unknown clients (ADR-007).
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// An IP prefix such as `192.168.1.0/24` or `2001:db8::/64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix_len: u8,
}

impl IpNet {
    /// The prefix of `prefix_len` bits around `addr`; `None` if longer than the address.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Option<Self> {
        (prefix_len <= max_prefix(addr)).then_some(Self { addr, prefix_len })
    }

    /// Whether `ip` is inside this prefix. Addresses of the other family never are.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix_len))
                    .unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix_len))
                    .unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for IpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

/// `"addr/len"` didn't parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidIpNet;

impl fmt::Display for InvalidIpNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected an IP prefix like 192.168.1.0/24 or 2001:db8::/64")
    }
}

impl std::error::Error for InvalidIpNet {}

impl FromStr for IpNet {
    type Err = InvalidIpNet;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, len) = s.split_once('/').ok_or(InvalidIpNet)?;
        let addr = addr.parse().map_err(|_| InvalidIpNet)?;
        let len = len.parse().map_err(|_| InvalidIpNet)?;
        Self::new(addr, len).ok_or(InvalidIpNet)
    }
}

fn max_prefix(addr: IpAddr) -> u8 {
    if addr.is_ipv4() { 32 } else { 128 }
}

/// The prefix length of a netmask: its leading one bits. `None` for a non-contiguous mask
/// such as `255.0.255.0`.
fn prefix_len(mask: IpAddr) -> Option<u8> {
    let (ones, total) = match mask {
        IpAddr::V4(m) => (u32::from(m).leading_ones(), u32::from(m).count_ones()),
        IpAddr::V6(m) => (u128::from(m).leading_ones(), u128::from(m).count_ones()),
    };
    if ones == total {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

/// Where the host's subnets come from. A trait so tests can count and script reads.
pub trait InterfaceSource {
    /// The subnet of every address on every interface.
    fn subnets(&self) -> io::Result<Vec<IpNet>>;
}

/// The real interfaces, via `getifaddrs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemInterfaces;

impl InterfaceSource for SystemInterfaces {
    fn subnets(&self) -> io::Result<Vec<IpNet>> {
        let mut nets = Vec::new();
        for ifa in nix::ifaddrs::getifaddrs()? {
            let Some(addr) = ifa.address.as_ref().and_then(ip_of) else {
                continue; // e.g. a link-layer address
            };
            let mask = ifa.netmask.as_ref().and_then(ip_of);
            // No mask: the address alone (a host prefix).
            let prefix = match mask.map(prefix_len) {
                None => max_prefix(addr),
                Some(Some(len)) => len,
                Some(None) => {
                    debug!(%addr, interface = ifa.interface_name, "non-contiguous netmask, skipped");
                    continue;
                }
            };
            nets.extend(IpNet::new(addr, prefix));
        }
        Ok(nets)
    }
}

fn ip_of(addr: &SockaddrStorage) -> Option<IpAddr> {
    if let Some(v4) = addr.as_sockaddr_in() {
        return Some(v4.ip().into());
    }
    addr.as_sockaddr_in6().map(|v6| v6.ip().into())
}

/// The client access list (ADR-007). Lives on the runtime thread; the interface list is
/// refreshed in place, never across an `.await`.
pub struct ClientAcl {
    extra: Vec<IpNet>,
    interfaces: RefCell<Vec<IpNet>>,
    last_read: Cell<Instant>,
    source: Box<dyn InterfaceSource>,
    loopback: bool,
}

impl ClientAcl {
    /// Reads the interfaces from `source` now. `extra` is `server.extra_networks`.
    pub fn new(extra: Vec<IpNet>, source: Box<dyn InterfaceSource>) -> io::Result<Self> {
        let interfaces = source.subnets()?;
        Ok(Self {
            extra,
            interfaces: RefCell::new(interfaces),
            last_read: Cell::new(Instant::now()),
            source,
            loopback: true,
        })
    }

    /// The default: the host's interfaces, no extra networks. If they can't be read, only
    /// loopback is allowed until a later refresh succeeds.
    pub fn system() -> Self {
        Self::new(Vec::new(), Box::new(SystemInterfaces)).unwrap_or_else(|error| {
            warn!(%error, "can't read interface addresses; allowing loopback only for now");
            Self {
                extra: Vec::new(),
                interfaces: RefCell::new(Vec::new()),
                last_read: Cell::new(Instant::now()),
                source: Box::new(SystemInterfaces),
                loopback: true,
            }
        })
    }

    /// Treats loopback clients like any other address. Only for tests that need a refused
    /// client on loopback; it can only refuse more, never allow more.
    pub fn deny_loopback(mut self) -> Self {
        self.loopback = false;
        self
    }

    /// Whether `client` may be answered. On a miss, re-reads the interfaces if the last
    /// read is at least 10 s old, then checks again.
    pub fn allows(&self, client: IpAddr) -> bool {
        if self.matches(client) {
            return true;
        }
        let now = Instant::now();
        if now.duration_since(self.last_read.get()) < REFRESH_INTERVAL {
            return false;
        }
        self.last_read.set(now);
        match self.source.subnets() {
            Ok(nets) => *self.interfaces.borrow_mut() = nets,
            Err(error) => debug!(%error, "interface refresh failed"),
        }
        self.matches(client)
    }

    fn matches(&self, client: IpAddr) -> bool {
        (self.loopback && client.is_loopback())
            || self.extra.iter().any(|n| n.contains(client))
            || self.interfaces.borrow().iter().any(|n| n.contains(client))
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn acl_prefix_math_v4_and_v6() {
        let lan = net("192.168.1.77/24");
        assert!(lan.contains(ip("192.168.1.1")) && lan.contains(ip("192.168.1.255")));
        assert!(!lan.contains(ip("192.168.2.1")) && !lan.contains(ip("::1")));
        assert!(net("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(net("10.0.0.1/32").contains(ip("10.0.0.1")));
        assert!(!net("10.0.0.1/32").contains(ip("10.0.0.2")));
        let v6 = net("2003:e1:ab::1/64");
        assert!(v6.contains(ip("2003:e1:ab:0:ffff::9")) && !v6.contains(ip("2003:e1:ac::1")));
        assert!(net("fe80::1/10").contains(ip("febf::1")));
        assert!(net("::/0").contains(ip("2001:db8::1")) && !net("::/0").contains(ip("1.2.3.4")));
        assert!(net("::1/128").contains(ip("::1")));
    }

    #[test]
    fn acl_parse_cidr() {
        assert_eq!(net("10.8.0.0/24").to_string(), "10.8.0.0/24");
        for bad in [
            "10.8.0.0",
            "10.8.0.0/33",
            "::/129",
            "x/8",
            "10.0.0.0/-1",
            "/8",
        ] {
            assert_eq!(bad.parse::<IpNet>(), Err(InvalidIpNet), "{bad}");
        }
    }

    #[test]
    fn acl_netmask_to_prefix_length() {
        assert_eq!(prefix_len(ip("255.255.255.0")), Some(24));
        assert_eq!(prefix_len(ip("255.255.255.255")), Some(32));
        assert_eq!(prefix_len(ip("0.0.0.0")), Some(0));
        assert_eq!(prefix_len(ip("ffff:ffff:ffff:ffff::")), Some(64));
        assert_eq!(
            prefix_len(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
            Some(128)
        );
        // Non-contiguous masks have no prefix length.
        assert_eq!(prefix_len(ip("255.0.255.0")), None);
        assert_eq!(prefix_len(ip("ffff::ffff")), None);
    }

    /// A scripted interface list that counts reads.
    struct Fake {
        nets: Rc<RefCell<Vec<IpNet>>>,
        reads: Rc<Cell<u32>>,
    }

    impl InterfaceSource for Fake {
        fn subnets(&self) -> io::Result<Vec<IpNet>> {
            self.reads.set(self.reads.get() + 1);
            Ok(self.nets.borrow().clone())
        }
    }

    type Shared<T> = Rc<RefCell<T>>;

    fn fake_acl(nets: &[&str], extra: &[&str]) -> (ClientAcl, Shared<Vec<IpNet>>, Rc<Cell<u32>>) {
        let nets = Rc::new(RefCell::new(nets.iter().map(|s| net(s)).collect()));
        let reads = Rc::new(Cell::new(0));
        let source = Fake {
            nets: Rc::clone(&nets),
            reads: Rc::clone(&reads),
        };
        let extra = extra.iter().map(|s| net(s)).collect();
        (
            ClientAcl::new(extra, Box::new(source)).unwrap(),
            nets,
            reads,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn acl_allows_loopback_interfaces_and_extra() {
        let (acl, _, _) = fake_acl(&["192.168.1.10/24", "2003:e1::5/64"], &["10.8.0.0/24"]);
        for allowed in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "192.168.1.200",
            "2003:e1::99",
            "10.8.0.7",
        ] {
            assert!(acl.allows(ip(allowed)), "{allowed}");
        }
        for denied in ["192.168.2.1", "8.8.8.8", "2003:e2::1", "10.8.1.1"] {
            assert!(!acl.allows(ip(denied)), "{denied}");
        }
        let acl = acl.deny_loopback();
        assert!(!acl.allows(ip("127.0.0.1")) && !acl.allows(ip("::1")));
    }

    #[tokio::test(start_paused = true)]
    async fn acl_refreshes_at_most_once_per_10_s() {
        let (acl, nets, reads) = fake_acl(&["2003:e1::5/64"], &[]);
        assert_eq!(reads.get(), 1, "read at startup");
        // The ISP hands out a new prefix.
        *nets.borrow_mut() = vec![net("2003:e2::5/64")];
        let client = ip("2003:e2::99");
        assert!(
            !acl.allows(client),
            "within 10 s of the last read: no refresh"
        );
        assert!(!acl.allows(client));
        assert_eq!(reads.get(), 1);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(acl.allows(client), "refreshed and found");
        assert_eq!(reads.get(), 2);
        // A flood of outsiders costs one read per 10 s.
        for _ in 0..100 {
            assert!(!acl.allows(ip("8.8.8.8")));
        }
        assert_eq!(reads.get(), 2);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(!acl.allows(ip("8.8.8.8")));
        assert_eq!(reads.get(), 3);
        // The old prefix is gone after the refresh.
        assert!(!acl.allows(ip("2003:e1::99")));
    }

    #[test]
    fn acl_system_interfaces_include_loopback_subnet() {
        let nets = SystemInterfaces.subnets().unwrap();
        assert!(nets.iter().any(|n| n.contains(ip("127.0.0.1"))), "{nets:?}");
    }
}
