//! Runtime wiring: one local runtime, route-isolated resolvers and shared UDP/TCP policy.
use crate::Config;
use crate::config::{UpstreamConfig, UpstreamServer};
use anyhow::{Context, ensure};
use arc_swap::ArcSwap;
use fenrir_api::Upstream;
use fenrir_cache::Cache;
use fenrir_dns_server::{
    ClientAcl, Server, ServerOptions, SystemInterfaces, TcpListener, UdpListener,
};
use fenrir_dns_wire::{NameBuf, QueryKey};
use fenrir_encrypted_upstream::DohTransport;
use fenrir_pipeline::{Pipeline, QueryEventSink};
use fenrir_policy::PolicySnapshot;
use fenrir_store::Route;
use fenrir_upstream::{
    Coalescing, Do53Transport, Forwarder, ForwarderOptions, Resolve, ResolveError, ResolveMeta,
    RouteId, Transport, UpstreamError,
};
use std::{cell::RefCell, future::Future, net::SocketAddr, rc::Rc, sync::Arc, time::Duration};
use tokio::{task::JoinSet, time::Instant};
/// Concrete transport dispatch (ADR-005).
#[derive(Debug)]
pub enum UpstreamTransport {
    /// UDP with TCP fallback on truncation.
    Do53(Do53Transport),
    /// DNS over HTTPS.
    Doh(DohTransport),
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
            Self::Doh(t) => t.exchange(query, key, deadline, out).await,
        }
    }
}
type Forward = Coalescing<Forwarder<UpstreamTransport>>;
/// One resolver per route, with the settings it was made from.
pub(crate) type Table = Vec<(RouteId, UpstreamConfig, Rc<Forward>)>;
/// Concrete resolver dispatch. Clones share one table, which the manager can replace while queries
/// run (SPEC-daemon §13.1). Missing conditional routes fail closed, never use default.
#[derive(Clone, Default)]
pub struct Resolver(Rc<RefCell<Table>>);
impl Resolver {
    /// Resolvers for the default upstreams and every conditional route.
    pub async fn new(config: &UpstreamConfig, routes: &[Route]) -> anyhow::Result<Self> {
        let resolver = Self::default();
        resolver.set(resolver.table(config, routes).await?);
        Ok(resolver)
    }
    /// The table for new settings. A resolver whose settings didn't change is kept, with its health
    /// data.
    pub(crate) async fn table(
        &self,
        config: &UpstreamConfig,
        routes: &[Route],
    ) -> anyhow::Result<Table> {
        let mut wanted = vec![(RouteId::DEFAULT, config.clone())];
        for route in routes {
            let servers = route_servers(&route.servers)?;
            let config = UpstreamConfig {
                servers,
                ..config.clone()
            };
            wanted.push((RouteId(u16::from(route.id)), config));
        }
        let mut table = Table::new();
        for (id, config) in wanted {
            let kept = self
                .0
                .borrow()
                .iter()
                .find(|r| r.0 == id && r.1 == config)
                .cloned();
            table.push(match kept {
                Some(entry) => entry,
                None => {
                    let resolver = Rc::new(forward(&config).await?);
                    (id, config, resolver)
                }
            });
        }
        Ok(table)
    }
    /// Every upstream and how it's doing, default ones first.
    pub(crate) fn status(&self) -> Vec<Upstream> {
        let table = self.0.borrow();
        let mut upstreams = Vec::new();
        for (route, config, resolver) in table.iter() {
            let health = resolver.inner().health();
            for (server, (rtt, healthy, error)) in config.servers.iter().zip(health) {
                upstreams.push(Upstream {
                    address: server.to_string(),
                    conditional: *route != RouteId::DEFAULT,
                    rtt_ms: rtt.map(|rtt| u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX)),
                    healthy,
                    error: error.map(|e| e.to_string()),
                });
            }
        }
        upstreams
    }
    /// Publishes `table`. Queries in flight finish on the resolver they started with.
    pub(crate) fn set(&self, table: Table) {
        *self.0.borrow_mut() = table;
    }
}
impl Resolve for Resolver {
    async fn resolve(
        &self,
        key: &QueryKey,
        route: RouteId,
        out: &mut Vec<u8>,
    ) -> Result<ResolveMeta, ResolveError> {
        let resolver = self
            .0
            .borrow()
            .iter()
            .find(|r| r.0 == route)
            .map(|r| r.2.clone());
        match resolver {
            Some(resolver) => resolver.resolve(key, route, out).await,
            None => {
                out.clear();
                Err(ResolveError::AllFailed)
            }
        }
    }
}
/// A route's newline-separated upstreams: plaintext only, for servers in the LAN.
pub(crate) fn route_servers(text: &str) -> anyhow::Result<Vec<UpstreamServer>> {
    let servers = text.lines().map(|s| s.parse().map(UpstreamServer::Plain));
    let servers: Vec<_> = servers
        .collect::<Result<_, _>>()
        .map_err(anyhow::Error::msg)?;
    ensure!(
        (1..=255).contains(&servers.len()),
        "a route needs 1 to 255 upstreams"
    );
    Ok(servers)
}
async fn forward(config: &UpstreamConfig) -> anyhow::Result<Forward> {
    let mut upstreams = Vec::new();
    for server in config.servers.clone() {
        upstreams.push(match server {
            UpstreamServer::Plain(addr) => UpstreamTransport::Do53(Do53Transport::new(addr.0)),
            UpstreamServer::Doh { url, ip } => {
                // Reads the system's certificates.
                let roots = config.roots.clone();
                let new = move || DohTransport::new(&url, ip, &roots);
                UpstreamTransport::Doh(tokio::task::spawn_blocking(new).await??)
            }
        });
    }
    let options = ForwarderOptions {
        attempt_timeout: config.attempt_timeout(),
        total_deadline: config.total_deadline(),
        max_outstanding: config.max_outstanding,
    };
    Ok(Coalescing::new(Forwarder::new(upstreams, options)))
}
type Handler<S> = Pipeline<Resolver, S>;
/// Bound DNS service; S is the real query-log sink in production.
pub struct Daemon<S: QueryEventSink> {
    udp: Vec<UdpListener<Handler<S>>>,
    tcp: Vec<TcpListener<Handler<S>>>,
    server: Server<Handler<S>>,
}
impl<S: QueryEventSink + 'static> Daemon<S> {
    /// Wire the resolver table, real event sink, cache and rate limiter before serving.
    pub fn bind(
        config: &Config,
        policy: Arc<ArcSwap<PolicySnapshot>>,
        sink: S,
        resolver: Resolver,
    ) -> anyhow::Result<Self> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn route(id: u8, servers: &str) -> Route {
        Route {
            id,
            suffix: format!("r{id}.test"),
            servers: servers.into(),
        }
    }

    #[tokio::test(flavor = "local")]
    async fn a_new_table_keeps_the_resolvers_whose_settings_did_not_change() {
        let mut config = UpstreamConfig::default();
        let routes = [route(1, "192.0.2.1"), route(2, "192.0.2.2:5353")];
        let resolver = Resolver::new(&config, &routes).await.unwrap();
        let before = resolver.0.borrow().clone();
        let same = |table: &Table, i: usize| Rc::ptr_eq(&table[i].2, &before[i].2);

        let changed = [route(1, "192.0.2.1:53"), route(2, "192.0.2.3")];
        let table = resolver.table(&config, &changed).await.unwrap();
        assert!(same(&table, 0) && same(&table, 1) && !same(&table, 2));

        config.servers.pop();
        let table = resolver.table(&config, &routes).await.unwrap();
        assert!(!same(&table, 0) && same(&table, 1) && same(&table, 2));
        config.attempt_timeout_ms += 1;
        assert!(!same(&resolver.table(&config, &routes).await.unwrap(), 1));

        for servers in [
            "",
            "nas",
            "192.0.2.1\n\n192.0.2.2",
            "https://a.test/#192.0.2.1",
        ] {
            assert!(resolver.table(&config, &[route(1, servers)]).await.is_err());
        }
    }
}
