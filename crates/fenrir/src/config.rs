//! The TOML config file (SPEC-daemon §3). Every key is optional; defaults come from the
//! module specs. Unknown keys are errors, so a typo never silently falls back to a default.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use fenrir_dns_server::IpNet;
use serde::Deserialize;

/// The whole config file.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// `[server]`: listeners and their limits.
    pub server: ServerConfig,
    /// `[upstream]`: where to forward and how long to wait.
    pub upstream: UpstreamConfig,
    /// `[log]`.
    pub log: LogConfig,
}

/// `[server]` (SPEC-dns-server §9).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ServerConfig {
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
            max_udp_payload: 1232,
            extra_networks: Vec::new(),
        }
    }
}

/// `[upstream]` (SPEC-upstream §5).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamConfig {
    /// Upstream resolvers, in order. Default: Quad9 (D2).
    pub servers: Vec<UpstreamAddr>,
    /// One attempt's timeout.
    pub attempt_timeout_ms: u64,
    /// The whole query's deadline.
    pub total_deadline_ms: u64,
    /// Upstream queries in flight at once.
    pub max_outstanding: usize,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        let quad9 = ["9.9.9.9", "149.112.112.112", "2620:fe::fe"];
        Self {
            servers: quad9.iter().filter_map(|s| s.parse().ok()).collect(),
            attempt_timeout_ms: 1_000,
            total_deadline_ms: 4_000,
            max_outstanding: 256,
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
    /// Reads and validates the config file at `path`.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("in config {}", path.display()))
    }

    /// Parses and validates config text.
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let config: Self = toml::from_str(text).context("invalid TOML")?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        let (s, u) = (&self.server, &self.upstream);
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
        assert_eq!(c.server.udp_in_flight, 512);
        assert_eq!(c.server.max_udp_payload, 1232);
        assert_eq!(c.server.tcp_connections, 64);
        assert_eq!(c.server.tcp_idle_timeout(), Duration::from_secs(10));
        assert!(c.server.extra_networks.is_empty());
        let servers: Vec<String> = c.upstream.servers.iter().map(|a| a.0.to_string()).collect();
        assert_eq!(
            servers,
            ["9.9.9.9:53", "149.112.112.112:53", "[2620:fe::fe]:53"]
        );
        assert_eq!(c.upstream.attempt_timeout(), Duration::from_secs(1));
        assert_eq!(c.upstream.total_deadline(), Duration::from_secs(4));
        assert_eq!(c.upstream.max_outstanding, 256);
        assert_eq!(c.log.level, "info");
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
        let servers: Vec<String> = c.upstream.servers.iter().map(|a| a.0.to_string()).collect();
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
    fn config_unknown_keys_rejected() {
        assert!(err("[server]\nlisten_on = []").contains("unknown field `listen_on`"));
        assert!(err("[cache]\nsize = 1").contains("unknown field `cache`"));
    }

    #[test]
    fn config_invalid_values_rejected() {
        let cases = [
            ("[server]\nlisten = []", "server.listen"),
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
    fn config_load_names_the_file() {
        let e = Config::load(Path::new("/nonexistent/fenrir.toml")).unwrap_err();
        assert!(format!("{e:#}").contains("/nonexistent/fenrir.toml"));
    }
}
