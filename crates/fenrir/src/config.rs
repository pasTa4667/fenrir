//! The TOML config file (SPEC-daemon §3). Every key is optional; defaults come from the
//! module specs. Unknown keys are errors, so a typo never silently falls back to a default.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use fenrir_cache::CacheOptions;
use fenrir_dns_server::IpNet;
use fenrir_encrypted_upstream::is_doh_url;
use serde::Deserialize;

/// The whole config file.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// The file this was read from, for reloading.
    #[serde(skip)]
    pub path: PathBuf,
    /// `[server]`: listeners and their limits.
    pub server: ServerConfig,
    /// `[upstream]`: where to forward and how long to wait.
    pub upstream: UpstreamConfig,
    /// `[log]`.
    pub log: LogConfig,
    /// `[storage]`: where Fenrir keeps its files.
    pub storage: StorageConfig,
    /// `[blocking]`: lists, blocking mode, special domains (SPEC-daemon §10).
    pub blocking: BlockingConfig,
    /// `[cache]`: the response cache (SPEC-daemon §11).
    pub cache: CacheConfig,
    /// Production query-log and gravity lifecycle settings.
    pub maintenance: MaintenanceConfig,
    /// `[api]`: the local HTTP API (SPEC-daemon §13.5).
    pub api: ApiConfig,
}

/// `[api]`. The address is always 127.0.0.1 (ADR-009).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    /// TCP port.
    pub port: u16,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self { port: 8053 }
    }
}

/// Production lifecycle intervals and bounded history retention.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MaintenanceConfig {
    /// Built-in local hostname (besides pi.hole).
    pub hostname: String,
    /// Seconds between serialized gravity updates.
    pub gravity_interval_secs: u64,
    /// Seconds between history transactions.
    pub flush_interval_secs: u64,
    /// History retention in days.
    pub retention_days: u32,
    /// Recent ring and pending event capacities.
    pub query_ring: usize,
}
impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            hostname: "fenrir".into(),
            gravity_interval_secs: 86400,
            flush_interval_secs: 60,
            retention_days: 30,
            query_ring: 100000,
        }
    }
}

/// `[cache]` (SPEC-cache §2).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct CacheConfig {
    /// Byte budget; 0 turns the cache off.
    pub size: usize,
    /// Cap on a positive entry's lifetime, in seconds.
    pub max_ttl: u32,
    /// Cap on an NXDOMAIN/NODATA entry's lifetime, in seconds.
    pub negative_max_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        let o = CacheOptions::default();
        Self {
            size: o.capacity,
            max_ttl: o.max_ttl,
            negative_max_ttl: o.negative_max_ttl,
        }
    }
}

impl CacheConfig {
    /// The cache's options.
    pub fn options(&self) -> CacheOptions {
        CacheOptions {
            capacity: self.size,
            max_ttl: self.max_ttl,
            negative_max_ttl: self.negative_max_ttl,
        }
    }
}

/// `[storage]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct StorageConfig {
    /// Optional first-start managed entity TOML; never reapplied after a successful seed.
    pub seed: Option<PathBuf>,
    /// Holds `gravity.bin`; created at startup if missing.
    pub data_dir: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("/var/lib/fenrir"),
            seed: None,
        }
    }
}

/// `[blocking]` (SPEC §1.2, SPEC-policy).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct BlockingConfig {
    /// Off forwards everything, special domains included.
    pub enabled: bool,
    /// How blocked queries are answered.
    pub mode: BlockingModeConfig,
    /// IP modes: answer A with this instead of the arrival address.
    pub force4: Option<Ipv4Addr>,
    /// IP modes: answer AAAA with this instead of the arrival address.
    pub force6: Option<Ipv6Addr>,
    /// TTL of blocked address records, in seconds.
    pub ttl: u32,
    /// Extended DNS Error in blocked replies.
    pub ede: EdeConfig,
    /// Exact allowlist.
    pub allow: Vec<String>,
    /// Exact denylist.
    pub deny: Vec<String>,
    /// Regex allowlist.
    pub allow_regex: Vec<String>,
    /// Regex denylist.
    pub deny_regex: Vec<String>,
    /// `[blocking.special]`.
    pub special: SpecialConfig,
    /// `[[blocking.adlists]]`: list files; their order gives the adlist ids.
    pub adlists: Vec<AdlistConfig>,
}

impl Default for BlockingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: BlockingModeConfig::Null,
            force4: None,
            force6: None,
            ttl: 2,
            ede: EdeConfig::Text,
            allow: Vec::new(),
            deny: Vec::new(),
            allow_regex: Vec::new(),
            deny_regex: Vec::new(),
            special: SpecialConfig::default(),
            adlists: Vec::new(),
        }
    }
}

/// `blocking.mode`, spelled as in Pi-hole.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
pub enum BlockingModeConfig {
    /// `0.0.0.0` / `::`.
    #[default]
    #[serde(rename = "NULL")]
    Null,
    /// The arrival address (or `force4`/`force6`).
    #[serde(rename = "IP")]
    Ip,
    /// Like `IP` for A, NODATA for the rest.
    #[serde(rename = "IP-NODATA-AAAA")]
    IpNodataAaaa,
    /// NXDOMAIN.
    #[serde(rename = "NXDOMAIN")]
    NxDomain,
    /// NODATA.
    #[serde(rename = "NODATA")]
    NoData,
}

/// `blocking.ede`.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EdeConfig {
    /// No Extended DNS Error.
    None,
    /// Code 15 only.
    Code,
    /// Code 15 and the list's name.
    #[default]
    Text,
}

/// `[blocking.special]`: each special domain's switch.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct SpecialConfig {
    /// `use-application-dns.net`.
    pub mozilla_canary: bool,
    /// `mask.icloud.com`, `mask-h2.icloud.com`.
    pub icloud_private_relay: bool,
    /// `resolver.arpa` and below.
    pub designated_resolver: bool,
}

impl Default for SpecialConfig {
    fn default() -> Self {
        Self {
            mozilla_canary: true,
            icloud_private_relay: true,
            designated_resolver: true,
        }
    }
}

/// One `[[blocking.adlists]]` entry: a list file.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdlistConfig {
    /// The file; relative paths are relative to the config file.
    pub path: PathBuf,
    /// Block or allow ("antigravity").
    #[serde(default)]
    pub kind: AdlistKind,
}

/// What an adlist's entries do.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AdlistKind {
    /// Its names are blocked.
    #[default]
    Block,
    /// Its names are allowed, beating block adlists and regex deny.
    Allow,
}

/// Most adlists: one bit each in the blocklist's adlist sets (SPEC-blocklist §7).
const MAX_ADLISTS: usize = 1024;
/// Longest blocked-reply TTL: one day.
const MAX_BLOCK_TTL: u32 = 86_400;

/// `[server]` (SPEC-dns-server §9).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
    /// Allowed queries per client window (0 explicitly disables rate limiting).
    pub rate_count: u32,
    /// Rate-window seconds.
    pub rate_interval_secs: u64,
    /// Active rate-limit client cap.
    pub rate_clients: usize,
    /// Addresses to serve DNS on, over UDP and TCP.
    pub listen: Vec<SocketAddr>,
    /// UDP queries handled at once.
    pub udp_in_flight: usize,
    /// Open TCP connections at once.
    pub tcp_connections: usize,
    /// TCP idle timeout (RFC 7766 §6.2.3).
    pub tcp_idle_timeout_ms: u64,
    /// Largest UDP reply in bytes, 512..=4096.
    pub max_udp_payload: u16,
    /// Networks answered besides loopback and the host's own subnets (ADR-007), e.g. a
    /// VPN whose interface has a /32.
    pub extra_networks: Vec<Network>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: vec![
                SocketAddr::from(([0, 0, 0, 0], 53)),
                SocketAddr::from(([0_u16; 8], 53)),
            ],
            udp_in_flight: 512,
            tcp_connections: 64,
            tcp_idle_timeout_ms: 10_000,
            rate_count: 1000,
            rate_interval_secs: 60,
            rate_clients: 4096,
            max_udp_payload: 1232,
            extra_networks: Vec::new(),
        }
    }
}

/// `[upstream]` (SPEC-upstream §5).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamConfig {
    /// Upstream resolvers, in order. Default: Quad9 over DoH (D2).
    pub servers: Vec<UpstreamServer>,
    /// One attempt's timeout.
    pub attempt_timeout_ms: u64,
    /// The whole query's deadline.
    pub total_deadline_ms: u64,
    /// Upstream queries in flight at once.
    pub max_outstanding: usize,
    /// For tests: the only authorities trusted for encrypted upstreams, DER. Not a config key.
    #[serde(skip)]
    pub roots: Vec<Vec<u8>>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        let quad9 = ["9.9.9.9", "149.112.112.112", "2620:fe::fe"];
        Self {
            servers: quad9
                .iter()
                .filter_map(|s| s.parse().ok())
                .map(|ip| UpstreamServer::Doh {
                    url: "https://dns.quad9.net/dns-query".to_owned(),
                    ip,
                })
                .collect(),
            attempt_timeout_ms: 1_000,
            total_deadline_ms: 4_000,
            max_outstanding: 256,
            roots: Vec::new(),
        }
    }
}

impl ServerConfig {
    /// `tcp_idle_timeout_ms` as a duration.
    pub fn tcp_idle_timeout(&self) -> Duration {
        Duration::from_millis(self.tcp_idle_timeout_ms)
    }
}

impl UpstreamConfig {
    /// `attempt_timeout_ms` as a duration.
    pub fn attempt_timeout(&self) -> Duration {
        Duration::from_millis(self.attempt_timeout_ms)
    }

    /// `total_deadline_ms` as a duration.
    pub fn total_deadline(&self) -> Duration {
        Duration::from_millis(self.total_deadline_ms)
    }
}

/// A CIDR prefix from the config, e.g. `"10.8.0.0/24"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Network(pub IpNet);

impl TryFrom<String> for Network {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
            .map(Self)
            .map_err(|e| format!("invalid network {s:?}: {e}"))
    }
}

/// `[log]`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// A tracing `EnvFilter` directive, e.g. `"info"` or `"fenrir=debug"`. `RUST_LOG` wins.
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_owned(),
        }
    }
}

/// A default upstream, as written in the config.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum UpstreamServer {
    /// Plaintext DNS over UDP and TCP.
    Plain(UpstreamAddr),
    /// DNS over HTTPS: `"https://NAME/PATH#IP"` (SPEC-daemon §14).
    Doh {
        /// The part before the `#`; the certificate must be valid for its host.
        url: String,
        /// Where to connect to, so that no DNS is needed to find the DNS server.
        ip: IpAddr,
    },
}

impl TryFrom<String> for UpstreamServer {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        if !s.starts_with("https:") {
            let addr = s.parse().map(Self::Plain);
            return addr.map_err(|e: String| e + ", or https://NAME/PATH#IP");
        }
        let (url, ip) = s.split_once('#').unwrap_or((&s, ""));
        match ip.parse() {
            Ok(ip) if is_doh_url(url) => Ok(Self::Doh {
                url: url.to_owned(),
                ip,
            }),
            _ => Err(format!(
                "invalid upstream {s:?}: expected https://NAME/PATH#IP, with the server's IP address"
            )),
        }
    }
}

impl fmt::Display for UpstreamServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(addr) => write!(f, "{}", addr.0),
            Self::Doh { url, ip } => write!(f, "{url}#{ip}"),
        }
    }
}

/// An upstream address: `"ip"` (port 53) or `"ip:port"` / `"[v6]:port"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct UpstreamAddr(pub SocketAddr);

impl FromStr for UpstreamAddr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            return Ok(Self(addr));
        }
        s.parse::<IpAddr>()
            .map(|ip| Self(SocketAddr::new(ip, 53)))
            .map_err(|_| format!("invalid upstream address {s:?}: expected IP or IP:port"))
    }
}

impl TryFrom<String> for UpstreamAddr {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl Config {
    /// Reads and validates the config file at `path`. Relative paths in it (data directory,
    /// list files) are resolved against the file's directory.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let mut config =
            Self::from_toml(&text).with_context(|| format!("in config {}", path.display()))?;
        if let Some(dir) = path.parent() {
            config.resolve_paths(dir);
        }
        config.path = path.to_owned();
        Ok(config)
    }

    /// Makes relative paths relative to `dir` (`join` keeps absolute ones as they are).
    fn resolve_paths(&mut self, dir: &Path) {
        self.storage.data_dir = dir.join(&self.storage.data_dir);
        if let Some(seed) = &mut self.storage.seed {
            *seed = dir.join(&*seed);
        }
        for list in &mut self.blocking.adlists {
            list.path = dir.join(&list.path);
        }
    }

    /// Parses and validates config text.
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Self = toml::from_str(text).context("invalid TOML")?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        let (s, u) = (&self.server, &self.upstream);
        let m = &self.maintenance;
        ensure!(
            (1..=31_536_000).contains(&m.gravity_interval_secs)
                && (1..=86400).contains(&m.flush_interval_secs)
                && (1..=3650).contains(&m.retention_days)
                && (1..=1_000_000).contains(&m.query_ring),
            "invalid maintenance bounds"
        );
        fenrir_dns_wire::NameBuf::from_text(&m.hostname).context("invalid maintenance.hostname")?;
        fenrir_dns_server::RateLimit::new(fenrir_dns_server::RateOptions {
            count: s.rate_count,
            interval: Duration::from_secs(s.rate_interval_secs),
            clients: s.rate_clients,
        })
        .map_err(anyhow::Error::msg)?;
        ensure!(self.api.port != 0, "api.port must not be 0");
        ensure!(!s.listen.is_empty(), "server.listen must not be empty");
        ensure!(
            s.udp_in_flight >= 1,
            "server.udp_in_flight must be at least 1"
        );
        ensure!(
            s.tcp_connections >= 1,
            "server.tcp_connections must be at least 1"
        );
        ensure!(
            s.tcp_idle_timeout_ms >= 1,
            "server.tcp_idle_timeout_ms must be at least 1"
        );
        ensure!(
            (512..=4096).contains(&s.max_udp_payload),
            "server.max_udp_payload must be within 512..=4096"
        );
        if u.servers.is_empty() || u.servers.len() > 255 {
            bail!("upstream.servers needs 1 to 255 entries");
        }
        let encrypted = |s: &UpstreamServer| matches!(s, UpstreamServer::Doh { .. });
        ensure!(
            u.servers.iter().all(encrypted) || !u.servers.iter().any(encrypted),
            "upstream.servers mixes encrypted and plaintext servers: when the encrypted ones fail, \
             everything would go out in plaintext"
        );
        ensure!(
            u.attempt_timeout_ms >= 1,
            "upstream.attempt_timeout_ms must be at least 1"
        );
        ensure!(
            u.attempt_timeout_ms <= u.total_deadline_ms,
            "upstream.attempt_timeout_ms must not exceed upstream.total_deadline_ms"
        );
        ensure!(
            u.max_outstanding >= 1,
            "upstream.max_outstanding must be at least 1"
        );
        let b = &self.blocking;
        ensure!(
            b.ttl <= MAX_BLOCK_TTL,
            "blocking.ttl must be at most {MAX_BLOCK_TTL} s"
        );
        ensure!(
            b.adlists.len() <= MAX_ADLISTS,
            "blocking.adlists has {} entries, at most {MAX_ADLISTS} are supported",
            b.adlists.len()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(text: &str) -> String {
        format!("{:#}", Config::from_toml(text).unwrap_err())
    }

    #[test]
    fn config_empty_file_gives_defaults() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c, Config::default());
        assert_eq!(c.server.listen.len(), 2);
        assert_eq!(c.api.port, 8053);
        assert_eq!(c.server.udp_in_flight, 512);
        assert_eq!(c.server.max_udp_payload, 1232);
        assert_eq!(c.server.tcp_connections, 64);
        assert_eq!(c.server.tcp_idle_timeout(), Duration::from_secs(10));
        assert!(c.server.extra_networks.is_empty());
        let servers: Vec<String> = c.upstream.servers.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            servers,
            [
                "https://dns.quad9.net/dns-query#9.9.9.9",
                "https://dns.quad9.net/dns-query#149.112.112.112",
                "https://dns.quad9.net/dns-query#2620:fe::fe",
            ]
        );
        assert_eq!(c.upstream.attempt_timeout(), Duration::from_secs(1));
        assert_eq!(c.upstream.total_deadline(), Duration::from_secs(4));
        assert_eq!(c.upstream.max_outstanding, 256);
        assert_eq!(c.log.level, "info");
        assert_eq!(c.cache.options(), CacheOptions::default());
        assert_eq!(c.cache.size, 4 << 20);
    }

    #[test]
    fn config_reads_the_cache_table() {
        let c = Config::from_toml("[cache]\nsize = 0\nmax_ttl = 60\nnegative_max_ttl = 5").unwrap();
        let o = c.cache.options();
        assert_eq!((o.capacity, o.max_ttl, o.negative_max_ttl), (0, 60, 5));
    }

    #[test]
    fn config_reads_every_key() {
        let c = Config::from_toml(
            r#"
            [server]
            listen = ["127.0.0.1:1053"]
            udp_in_flight = 8
            max_udp_payload = 4096
            tcp_connections = 2
            tcp_idle_timeout_ms = 300
            extra_networks = ["10.8.0.0/24", "fd00::/8"]
            [upstream]
            servers = ["192.0.2.1", "192.0.2.2:5353", "[2001:db8::1]:54"]
            attempt_timeout_ms = 10
            total_deadline_ms = 20
            max_outstanding = 3
            [log]
            level = "fenrir=trace"
            "#,
        )
        .unwrap();
        assert_eq!(c.server.listen, ["127.0.0.1:1053".parse().unwrap()]);
        assert_eq!(c.server.udp_in_flight, 8);
        assert_eq!(c.server.max_udp_payload, 4096);
        assert_eq!(c.server.tcp_connections, 2);
        assert_eq!(c.server.tcp_idle_timeout(), Duration::from_millis(300));
        let nets: Vec<String> = c
            .server
            .extra_networks
            .iter()
            .map(|n| n.0.to_string())
            .collect();
        assert_eq!(nets, ["10.8.0.0/24", "fd00::/8"]);
        let servers: Vec<String> = c.upstream.servers.iter().map(|s| s.to_string()).collect();
        assert_eq!(
            servers,
            ["192.0.2.1:53", "192.0.2.2:5353", "[2001:db8::1]:54"]
        );
        assert_eq!(c.upstream.attempt_timeout(), Duration::from_millis(10));
        assert_eq!(c.upstream.total_deadline(), Duration::from_millis(20));
        assert_eq!(c.upstream.max_outstanding, 3);
        assert_eq!(c.log.level, "fenrir=trace");
    }

    #[test]
    fn config_reads_encrypted_upstreams() {
        let servers = [
            "https://dns.quad9.net/dns-query#9.9.9.9",
            "https://dns.example:8443/#2001:db8::1",
        ];
        let c = Config::from_toml(&format!("[upstream]\nservers = {servers:?}")).unwrap();
        let read: Vec<String> = c.upstream.servers.iter().map(|s| s.to_string()).collect();
        assert_eq!(read, servers);
    }

    #[test]
    fn config_unknown_keys_rejected() {
        assert!(err("[server]\nlisten_on = []").contains("unknown field `listen_on`"));
        assert!(err("[cache]\nsizes = 1").contains("unknown field `sizes`"));
    }

    #[test]
    fn config_invalid_values_rejected() {
        let cases = [
            ("[server]\nlisten = []", "server.listen"),
            ("[api]\nport = 0", "api.port"),
            ("[api]\nlisten = \"0.0.0.0\"", "unknown field `listen`"),
            ("[server]\nudp_in_flight = 0", "server.udp_in_flight"),
            ("[server]\nmax_udp_payload = 511", "server.max_udp_payload"),
            ("[server]\ntcp_connections = 0", "server.tcp_connections"),
            (
                "[server]\nextra_networks = [\"10.0.0.0\"]",
                "invalid network",
            ),
            (
                "[server]\ntcp_idle_timeout_ms = 0",
                "server.tcp_idle_timeout_ms",
            ),
            ("[server]\nmax_udp_payload = 4097", "server.max_udp_payload"),
            ("[upstream]\nservers = []", "upstream.servers"),
            (
                "[upstream]\nattempt_timeout_ms = 0",
                "attempt_timeout_ms must be at least",
            ),
            ("[upstream]\nattempt_timeout_ms = 5000", "must not exceed"),
            (
                "[upstream]\nmax_outstanding = 0",
                "upstream.max_outstanding",
            ),
            (
                "[upstream]\nservers = [\"quad9\"]",
                "invalid upstream address",
            ),
            (
                "[upstream]\nservers = [\"https://dns.quad9.net/dns-query\"]",
                "with the server's IP address",
            ),
            (
                "[upstream]\nservers = [\"https://#9.9.9.9\"]",
                "expected https://NAME/PATH#IP",
            ),
            (
                "[upstream]\nservers = [\"tls://9.9.9.9#dns.quad9.net\"]",
                "invalid upstream address",
            ),
            (
                "[upstream]\nservers = [\"9.9.9.9\", \"https://dns.quad9.net/dns-query#9.9.9.9\"]",
                "mixes encrypted and plaintext",
            ),
        ];
        for (text, expected) in cases {
            let e = err(text);
            assert!(e.contains(expected), "{text:?} → {e}");
        }
        let many: Vec<String> = (0..256)
            .map(|i| format!("\"10.0.{}.{}\"", i / 256, i % 256))
            .collect();
        let e = err(&format!("[upstream]\nservers = [{}]", many.join(",")));
        assert!(e.contains("1 to 255"), "{e}");
    }

    #[test]
    fn config_blocking_defaults() {
        let c = Config::from_toml("").unwrap();
        assert_eq!(c.storage.data_dir, Path::new("/var/lib/fenrir"));
        let b = &c.blocking;
        assert!(b.enabled && b.adlists.is_empty() && b.deny.is_empty());
        assert_eq!(
            (b.mode, b.ttl, b.ede),
            (BlockingModeConfig::Null, 2, EdeConfig::Text)
        );
        assert_eq!((b.force4, b.force6), (None, None));
        assert_eq!(b.special, SpecialConfig::default());
        assert!(b.special.mozilla_canary && b.special.designated_resolver);
    }

    #[test]
    fn config_reads_every_blocking_key() {
        let c = Config::from_toml(
            r#"
            [storage]
            data_dir = "data"
            [blocking]
            enabled = false
            mode = "IP-NODATA-AAAA"
            force4 = "10.0.0.1"
            force6 = "fd00::1"
            ttl = 60
            ede = "code"
            allow = ["good.test"]
            deny = ["bad.test"]
            allow_regex = ["^ok"]
            deny_regex = ["ads"]
            [blocking.special]
            mozilla_canary = false
            icloud_private_relay = false
            designated_resolver = false
            [[blocking.adlists]]
            path = "lists/a.txt"
            [[blocking.adlists]]
            path = "/abs/b.txt"
            kind = "allow"
            "#,
        )
        .unwrap();
        assert_eq!(c.storage.data_dir, Path::new("data"));
        let b = &c.blocking;
        assert!(!b.enabled);
        assert_eq!(b.mode, BlockingModeConfig::IpNodataAaaa);
        assert_eq!(b.force4, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(b.force6, Some("fd00::1".parse().unwrap()));
        assert_eq!((b.ttl, b.ede), (60, EdeConfig::Code));
        assert_eq!((b.allow.len(), b.deny.len()), (1, 1));
        assert_eq!((b.allow_regex.len(), b.deny_regex.len()), (1, 1));
        assert!(!b.special.mozilla_canary && !b.special.icloud_private_relay);
        assert!(!b.special.designated_resolver);
        assert_eq!(b.adlists[0].kind, AdlistKind::Block);
        assert_eq!(b.adlists[1].kind, AdlistKind::Allow);
        for (text, mode) in [
            ("NULL", BlockingModeConfig::Null),
            ("IP", BlockingModeConfig::Ip),
            ("NXDOMAIN", BlockingModeConfig::NxDomain),
            ("NODATA", BlockingModeConfig::NoData),
        ] {
            let c = Config::from_toml(&format!("[blocking]\nmode = \"{text}\"")).unwrap();
            assert_eq!(c.blocking.mode, mode);
        }
    }

    #[test]
    fn config_invalid_blocking_values_rejected() {
        let cases = [
            ("[blocking]\nmode = \"null\"", "unknown variant `null`"),
            ("[blocking]\nede = \"TEXT\"", "unknown variant `TEXT`"),
            ("[blocking]\nforce4 = \"fd00::1\"", "invalid IPv4"),
            ("[blocking]\nttl = 86401", "blocking.ttl"),
            ("[blocking]\nlists = []", "unknown field `lists`"),
            ("[blocking.special]\nesni = true", "unknown field `esni`"),
            (
                "[[blocking.adlists]]\nkind = \"block\"",
                "missing field `path`",
            ),
            (
                "[[blocking.adlists]]\npath = \"a\"\nkind = \"deny\"",
                "unknown variant `deny`",
            ),
        ];
        for (text, expected) in cases {
            let e = err(text);
            assert!(e.contains(expected), "{text:?} → {e}");
        }
        let many = "[[blocking.adlists]]\npath = \"a\"\n".repeat(1025);
        assert!(err(&many).contains("at most 1024"));
    }

    #[test]
    fn config_load_resolves_relative_paths() {
        let dir = std::env::temp_dir().join(format!("fenrir-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fenrir.toml");
        let text = "[storage]\ndata_dir = \"data\"\n[[blocking.adlists]]\npath = \"lists/a.txt\"\n\
                    [[blocking.adlists]]\npath = \"/abs/b.txt\"\n";
        std::fs::write(&path, text).unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.storage.data_dir, dir.join("data"));
        assert_eq!(c.blocking.adlists[0].path, dir.join("lists/a.txt"));
        assert_eq!(c.blocking.adlists[1].path, Path::new("/abs/b.txt"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_files_in_deploy_are_valid() {
        let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy");
        let mut checked = 0;
        for file in std::fs::read_dir(deploy).unwrap() {
            let path = file.unwrap().path();
            // `…-managed.toml` is a seed file, not a config.
            let name = path.to_string_lossy().into_owned();
            if name.ends_with(".toml") && !name.ends_with("-managed.toml") {
                Config::load(&path).unwrap();
                checked += 1;
            }
        }
        assert!(checked >= 5);
    }

    #[test]
    fn config_load_names_the_file() {
        let e = Config::load(Path::new("/nonexistent/fenrir.toml")).unwrap_err();
        assert!(format!("{e:#}").contains("/nonexistent/fenrir.toml"));
    }
}
