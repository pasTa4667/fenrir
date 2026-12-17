//! Runtime wiring (SPEC-daemon §4): one `LocalRuntime` (ADR-001), the listeners, the
//! forwarder, and shutdown on SIGINT/SIGTERM.

use std::net::SocketAddr;

use anyhow::Context;
use fenrir_dns_server::{Server, ServerOptions, UdpListener};
use fenrir_dns_wire::QueryKey;
use fenrir_upstream::{Forwarder, ForwarderOptions, Transport, UdpTransport, UpstreamError};
use tokio::runtime::{Builder, LocalOptions};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::info;

use crate::{Config, ForwardHandler};

/// How the daemon reaches an upstream. One concrete enum instead of `dyn` (ADR-005); DoT and
/// DoH join it at M7.
#[derive(Debug)]
pub enum UpstreamTransport {
    /// Plain DNS over UDP.
    Udp(UdpTransport),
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
            Self::Udp(t) => t.exchange(query, key, deadline, resp).await,
        }
    }
}

/// The daemon's one resolver type (ADR-005).
pub type Resolver = Forwarder<UpstreamTransport>;
type Handler = ForwardHandler<Resolver>;

/// Every socket bound, ready to [`run`](Self::run).
pub struct Daemon {
    udp: Vec<UdpListener<Handler>>,
}

impl Daemon {
    /// Builds the forwarder and binds every listener. Call it inside the runtime.
    pub fn bind(config: &Config) -> anyhow::Result<Self> {
        let up = &config.upstream;
        let upstreams = up
            .servers
            .iter()
            .map(|a| UpstreamTransport::Udp(UdpTransport::new(a.0)))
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
            max_udp_payload: config.server.max_udp_payload,
            ..ServerOptions::default()
        };
        let handler = ForwardHandler::new(forwarder, config.server.max_udp_payload);
        let server = Server::new(handler, options);
        let udp = config
            .server
            .listen
            .iter()
            .map(|&addr| {
                server
                    .bind_udp(addr)
                    .with_context(|| format!("binding UDP {addr}"))
            })
            .collect::<anyhow::Result<_>>()?;
        Ok(Self { udp })
    }

    /// The bound UDP addresses (real ports when the config said port 0).
    pub fn udp_addrs(&self) -> Vec<SocketAddr> {
        self.udp.iter().map(UdpListener::local_addr).collect()
    }

    /// Serves until this future is dropped; dropping it stops every listener.
    pub async fn run(self) {
        let mut listeners = JoinSet::new();
        for udp in self.udp {
            listeners.spawn_local(udp.run());
        }
        while listeners.join_next().await.is_some() {}
    }
}

/// Runs the daemon until SIGINT or SIGTERM.
pub fn serve(config: Config) -> anyhow::Result<()> {
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build_local(LocalOptions::default())
        .context("starting the runtime")?;
    runtime.block_on(async {
        let daemon = Daemon::bind(&config)?;
        let servers: Vec<_> = config.upstream.servers.iter().map(|a| a.0).collect();
        info!(?servers, "forwarding");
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
