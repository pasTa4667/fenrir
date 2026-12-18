//! Runtime wiring: one local runtime, route-isolated resolvers and shared UDP/TCP policy.
use crate::Config;
use anyhow::{Context, ensure};
use arc_swap::ArcSwap;
use fenrir_cache::Cache;
use fenrir_dns_server::{
    ClientAcl, Server, ServerOptions, SystemInterfaces, TcpListener, UdpListener,
};
use fenrir_dns_wire::{NameBuf, QueryKey};
use fenrir_pipeline::{NoopSink, Pipeline, QueryEventSink};
use fenrir_policy::PolicySnapshot;
use fenrir_store::Managed;
use fenrir_upstream::{
    Coalescing, Do53Transport, Forwarder, ForwarderOptions, Resolve, ResolveError, ResolveMeta,
    RouteId, Transport, UpstreamError,
};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::Instant};
/// Concrete transport dispatch (ADR-005); encrypted transports join in M7.
#[derive(Debug)]
pub enum UpstreamTransport {
    /// UDP with TCP fallback on truncation.
    Do53(Do53Transport),
}
impl Transport for UpstreamTransport {
    async fn exchange(
        &self,
        query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        out: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        match self {
            Self::Do53(t) => t.exchange(query, key, deadline, out).await,
        }
    }
}
type Forward = Coalescing<Forwarder<UpstreamTransport>>;
/// Concrete resolver dispatch; missing conditional routes fail closed, never use default.
pub struct Resolver {
    default: Forward,
    routes: Vec<(RouteId, Forward)>,
}
impl Resolve for Resolver {
    async fn resolve(
        &self,
        key: &QueryKey,
        route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        if route == RouteId::DEFAULT {
            self.default.resolve(key, route, out).await
        } else if let Some((_, resolver)) = self.routes.iter().find(|r| r.0 == route) {
            resolver.resolve(key, route, out).await
        } else {
            out.clear();
            Err(ResolveError::AllFailed)
        }
    }
}
fn forward(config: &Config, servers: Vec<SocketAddr>) -> Forward {
    Coalescing::new(Forwarder::new(
        servers
            .into_iter()
            .map(|a| UpstreamTransport::Do53(Do53Transport::new(a)))
            .collect(),
        ForwarderOptions {
            attempt_timeout: config.upstream.attempt_timeout(),
            total_deadline: config.upstream.total_deadline(),
            max_outstanding: config.upstream.max_outstanding,
        },
    ))
}
type Handler<S> = Pipeline<Resolver, S>;
/// Bound DNS service; S is the real query-log sink in production or NoopSink in harnesses.
pub struct Daemon<S: QueryEventSink = NoopSink> {
    udp: Vec<UdpListener<Handler<S>>>,
    tcp: Vec<TcpListener<Handler<S>>>,
    server: Server<Handler<S>>,
}
impl Daemon<NoopSink> {
    /// Bind an already built policy with no persistence (hermetic embedding/tests).
    pub fn bind(config: &Config, policy: Arc<ArcSwap<PolicySnapshot>>) -> anyhow::Result<Self> {
        Self::bind_managed(config, policy, NoopSink, &Managed::default())
    }
}
impl<S: QueryEventSink + 'static> Daemon<S> {
    /// Wire typed route resolvers, real event sink, cache and rate limiter before serving.
    pub fn bind_managed(
        config: &Config,
        policy: Arc<ArcSwap<PolicySnapshot>>,
        sink: S,
        state: &Managed,
    ) -> anyhow::Result<Self> {
        let mut routes = Vec::new();
        for route in &state.routes {
            let servers: Result<Vec<SocketAddr>, _> =
                route.servers.lines().map(str::parse).collect();
            let servers = servers?;
            ensure!(
                !servers.is_empty() && servers.len() <= 255,
                "route needs 1..255 upstreams"
            );
            routes.push((RouteId(u16::from(route.id)), forward(config, servers)));
        }
        let resolver = Resolver {
            default: forward(
                config,
                config.upstream.servers.iter().map(|a| a.0).collect(),
            ),
            routes,
        };
        let rate_limit = fenrir_dns_server::RateOptions {
            count: config.server.rate_count,
            interval: Duration::from_secs(config.server.rate_interval_secs),
            clients: config.server.rate_clients,
        };
        fenrir_dns_server::RateLimit::new(rate_limit).map_err(anyhow::Error::msg)?;
        let options = ServerOptions {
            rate_limit,
            udp_in_flight: config.server.udp_in_flight,
            tcp_connections: config.server.tcp_connections,
            tcp_idle_timeout: config.server.tcp_idle_timeout(),
            max_udp_payload: config.server.max_udp_payload,
            ..ServerOptions::default()
        };
        let handler = Pipeline::new(resolver, policy, sink, config.server.max_udp_payload)
            .with_cache(Cache::new(config.cache.options()))
            .with_hostname(NameBuf::from_text(&config.maintenance.hostname)?);
        let acl = ClientAcl::new(
            config.server.extra_networks.iter().map(|n| n.0).collect(),
            Box::new(SystemInterfaces),
        )
        .context("reading interface addresses")?;
        let server = Server::with_acl(handler, options, acl);
        let (mut udp, mut tcp) = (Vec::new(), Vec::new());
        for &addr in &config.server.listen {
            let u = server
                .bind_udp(addr)
                .with_context(|| format!("binding UDP {addr}"))?;
            tcp.push(server.bind_tcp(u.local_addr())?);
            udp.push(u);
        }
        Ok(Self { udp, tcp, server })
    }
    /// Resolved listening addresses (also when port 0 was configured).
    pub fn udp_addrs(&self) -> Vec<SocketAddr> {
        self.udp.iter().map(UdpListener::local_addr).collect()
    }
    /// TCP addresses match UDP.
    pub fn tcp_addrs(&self) -> Vec<SocketAddr> {
        self.tcp.iter().map(TcpListener::local_addr).collect()
    }
    /// Serve until cancelled; production uses run_until for bounded graceful drain.
    pub async fn run(self) {
        self.run_until(std::future::pending()).await;
    }
    /// Stop listeners, drain children for up to two seconds, then cancel leftovers.
    pub async fn run_until(self, shutdown: impl Future<Output = ()>) {
        let mut listeners = JoinSet::new();
        for u in self.udp {
            listeners.spawn_local(u.run());
        }
        for t in self.tcp {
            listeners.spawn_local(t.run());
        }
        let shutdown = std::pin::pin!(shutdown);
        let mut shutdown = shutdown;
        loop {
            tokio::select! {_=&mut shutdown=>break,result=listeners.join_next()=>{if result.is_none(){break;}}}
        }
        drop(listeners);
        self.server.shutdown(Duration::from_secs(2)).await;
    }
}
