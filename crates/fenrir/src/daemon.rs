//! Runtime wiring (SPEC-daemon §4): one `LocalRuntime` (ADR-001), the listeners, the pipeline,
//! the forwarder, and shutdown on SIGINT/SIGTERM.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use arc_swap::ArcSwap;
use fenrir_cache::Cache;
use fenrir_dns_server::{
    ClientAcl, Server, ServerOptions, SystemInterfaces, TcpListener, UdpListener,
};
use fenrir_dns_wire::QueryKey;
use fenrir_pipeline::{NoopSink, Pipeline};
use fenrir_policy::PolicySnapshot;
use fenrir_upstream::{
    Coalescing, Do53Transport, Forwarder, ForwarderOptions, Transport, UpstreamError,
};
use tokio::runtime::{Builder, LocalOptions};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::info;

use crate::Config;

/// How the daemon reaches an upstream. One concrete enum instead of `dyn` (ADR-005); DoT and
/// DoH join it at M7.
#[derive(Debug)]
pub enum UpstreamTransport {
    /// Plain DNS on port 53: UDP, then TCP when the reply is truncated.
    Do53(Do53Transport),
}

impl Transport for UpstreamTransport {
    async fn exchange(
        &self,
        query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        match self {
            Self::Do53(t) => t.exchange(query, key, deadline, resp).await,
        }
    }
}

/// The daemon's one resolver type (ADR-005): the forwarder, with identical in-flight
/// queries coalesced (SPEC-upstream §8).
pub type Resolver = Coalescing<Forwarder<UpstreamTransport>>;
type Handler = Pipeline<Resolver, NoopSink>;

/// Every socket bound, ready to [`run`](Self::run).
pub struct Daemon {
    udp: Vec<UdpListener<Handler>>,
    tcp: Vec<TcpListener<Handler>>,
}

impl Daemon {
    /// Builds the forwarder and the pipeline over `policy` (from [`build_policy`]) and binds
    /// every listener. Call it inside the runtime.
    ///
    /// [`build_policy`]: crate::build_policy
    pub fn bind(config: &Config, policy: Arc<ArcSwap<PolicySnapshot>>) -> anyhow::Result<Self> {
        let up = &config.upstream;
        let upstreams = up
            .servers
            .iter()
            .map(|a| UpstreamTransport::Do53(Do53Transport::new(a.0)))
            .collect();
        let forwarder = Forwarder::new(
            upstreams,
            ForwarderOptions {
                attempt_timeout: up.attempt_timeout(),
                total_deadline: up.total_deadline(),
                max_outstanding: up.max_outstanding,
            },
        );
        let options = ServerOptions {
            udp_in_flight: config.server.udp_in_flight,
            tcp_connections: config.server.tcp_connections,
            tcp_idle_timeout: config.server.tcp_idle_timeout(),
            max_udp_payload: config.server.max_udp_payload,
            ..ServerOptions::default()
        };
        let resolver = Coalescing::new(forwarder);
        let handler = Pipeline::new(resolver, policy, NoopSink, config.server.max_udp_payload)
            .with_cache(Cache::new(config.cache.options()));
        let extra = config.server.extra_networks.iter().map(|n| n.0).collect();
        let acl = ClientAcl::new(extra, Box::new(SystemInterfaces))
            .context("reading interface addresses for the client ACL")?;
        let server = Server::with_acl(handler, options, acl);
        let (mut udp, mut tcp) = (Vec::new(), Vec::new());
        for &addr in &config.server.listen {
            let u = server
                .bind_udp(addr)
                .with_context(|| format!("binding UDP {addr}"))?;
            // Same port as UDP, also when the config says port 0 (tests).
            let addr = u.local_addr();
            tcp.push(
                server
                    .bind_tcp(addr)
                    .with_context(|| format!("binding TCP {addr}"))?,
            );
            udp.push(u);
        }
        Ok(Self { udp, tcp })
    }

    /// The bound UDP addresses (real ports when the config said port 0).
    pub fn udp_addrs(&self) -> Vec<SocketAddr> {
        self.udp.iter().map(UdpListener::local_addr).collect()
    }

    /// The bound TCP addresses: the same as [`udp_addrs`](Self::udp_addrs).
    pub fn tcp_addrs(&self) -> Vec<SocketAddr> {
        self.tcp.iter().map(TcpListener::local_addr).collect()
    }

    /// Serves until this future is dropped; dropping it stops every listener.
    pub async fn run(self) {
        let mut listeners = JoinSet::new();
        for udp in self.udp {
            listeners.spawn_local(udp.run());
        }
        for tcp in self.tcp {
            listeners.spawn_local(tcp.run());
        }
        while listeners.join_next().await.is_some() {}
    }
}

/// Compiles the lists, then runs the daemon until SIGINT or SIGTERM.
pub fn serve(config: Config) -> anyhow::Result<()> {
    // File I/O: before the runtime exists (SPEC-daemon §10.3).
    let policy = crate::build_policy(&config)?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build_local(LocalOptions::default())
        .context("starting the runtime")?;
    runtime.block_on(async {
        let daemon = Daemon::bind(&config, policy)?;
        let servers: Vec<_> = config.upstream.servers.iter().map(|a| a.0).collect();
        info!(?servers, cache_bytes = config.cache.size, "forwarding");
        let mut terminate = signal(SignalKind::terminate()).context("installing SIGTERM")?;
        tokio::select! {
            () = daemon.run() => {}
            result = tokio::signal::ctrl_c() => result.context("waiting for Ctrl-C")?,
            _ = terminate.recv() => {}
        }
        info!("shutting down");
        Ok(())
    })
}
