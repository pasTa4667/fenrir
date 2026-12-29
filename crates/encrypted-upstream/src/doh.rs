//! One DoH server: a query is a `POST`, and one HTTP/2 connection carries them all.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

use fenrir_dns_wire::{QueryKey, age_ttls, response_matches, strip_padding, write_padded_query};
use fenrir_upstream::{Transport, UpstreamError};
use reqwest::header::{ACCEPT, AGE, CONTENT_TYPE};
use reqwest::{Certificate, Client, RequestBuilder, Url, redirect};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};
use tracing::debug;

use crate::tls::classify;
use crate::{Error, tls_provider};

/// The media type of a DNS message (RFC 8484 §6).
const DNS_MESSAGE: &str = "application/dns-message";
/// Longest DNS message.
const MAX_REPLY: usize = 65_535;
/// How long a request may run on after its attempt gave up: enough for a slow handshake.
const REQUEST_TIME: Duration = Duration::from_secs(10);
/// HTTP/2 pings find a dead connection while a request is open.
const PING_INTERVAL: Duration = Duration::from_secs(2);
const PING_TIMEOUT: Duration = Duration::from_secs(3);
const IDLE_TIME: Duration = Duration::from_secs(60);

/// Sends queries to one DoH server.
#[derive(Debug)]
pub struct DohTransport {
    client: Client,
    url: Url,
    /// A request that outlives its attempt is running, or may be; see [`Keeper`].
    kept: Arc<AtomicBool>,
}

/// Whether `url` can be a DoH server: `https`, a host, and no password, query or fragment.
pub fn is_doh_url(url: &str) -> bool {
    parse(url).is_some()
}

fn parse(url: &str) -> Option<Url> {
    let url = Url::parse(url).ok()?;
    let plain = url.username().is_empty() && url.password().is_none();
    let complete = url.query().is_none() && url.fragment().is_none();
    (url.scheme() == "https" && url.has_host() && plain && complete).then_some(url)
}

impl DohTransport {
    /// A transport for `url` at address `ip`, so no DNS is needed to find it. The certificate must
    /// be valid for the URL's host and signed by one of `roots` (DER), or by an authority the
    /// system trusts if that's empty. Reads files: don't call it on the DNS runtime.
    pub fn new(url: &str, ip: IpAddr, roots: &[Vec<u8>]) -> Result<Self, Error> {
        tls_provider()?;
        let url = parse(url).ok_or(Error::Url)?;
        let mut client = Client::builder()
            .https_only(true)
            .http2_prior_knowledge()
            .no_proxy()
            .redirect(redirect::Policy::none())
            // Port 0: the URL's port.
            .resolve(url.host_str().unwrap_or_default(), SocketAddr::new(ip, 0))
            .timeout(REQUEST_TIME)
            .pool_idle_timeout(IDLE_TIME)
            .http2_keep_alive_interval(PING_INTERVAL)
            .http2_keep_alive_timeout(PING_TIMEOUT);
        if !roots.is_empty() {
            let roots: Result<Vec<_>, _> = roots.iter().map(|r| Certificate::from_der(r)).collect();
            client = client.tls_certs_only(roots.map_err(Error::Client)?);
        }
        Ok(Self {
            client: client.build().map_err(Error::Client)?,
            url,
            kept: Arc::default(),
        })
    }
}

impl Transport for DohTransport {
    /// `query` is for plaintext transports; this one sends its own, padded and with ID 0.
    async fn exchange(
        &self,
        _query: &mut [u8],
        key: &QueryKey,
        deadline: Instant,
        resp: &mut Vec<u8>,
    ) -> Result<(), UpstreamError> {
        resp.clear();
        let mut body = Vec::new();
        write_padded_query(key, &mut body);
        let request = self.client.post(self.url.clone()).body(body);
        let keeper = Keeper::claim(&self.kept);
        let keep = keeper.is_some();
        // Dropping the set aborts the request.
        let mut task = JoinSet::new();
        task.spawn_local(async move {
            let _keeper = keeper;
            fetch(request).await
        });
        let Ok(done) = timeout_at(deadline, task.join_next()).await else {
            if keep {
                task.detach_all();
            }
            return Err(UpstreamError::Timeout);
        };
        let reply = done.and_then(Result::ok);
        let reply = reply.ok_or(UpstreamError::Malformed)??;
        if !response_matches(&reply, 0, key) {
            return Err(UpstreamError::Malformed);
        }
        *resp = reply;
        Ok(())
    }
}

/// The one request per server that runs on after its attempt gave up. `reqwest` drops a handshake
/// with the request that started it, so without this, attempts shorter than a handshake would never
/// get a connection. It also keeps the pings going that find a dead one.
struct Keeper(Arc<AtomicBool>);

impl Keeper {
    fn claim(kept: &Arc<AtomicBool>) -> Option<Self> {
        (!kept.swap(true, Relaxed)).then(|| Self(Arc::clone(kept)))
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        self.0.store(false, Relaxed);
    }
}

/// Sends one request and returns the DNS message in the answer, ready for the cache.
async fn fetch(request: RequestBuilder) -> Result<Vec<u8>, UpstreamError> {
    let request = request
        .header(CONTENT_TYPE, DNS_MESSAGE)
        .header(ACCEPT, DNS_MESSAGE);
    let mut response = request.send().await.map_err(|e| classify(&e))?;
    let media_type = response.headers().get(CONTENT_TYPE);
    if response.status() != 200 || media_type.is_none_or(|t| t != DNS_MESSAGE) {
        debug!(status = %response.status(), ?media_type, "not a DoH answer; is the URL right?");
        return Err(UpstreamError::Malformed);
    }
    let age = response.headers().get(AGE);
    let age: Option<u32> = age.and_then(|v| v.to_str().ok()?.parse().ok());
    let mut reply = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| classify(&e))? {
        if reply.len() + chunk.len() > MAX_REPLY {
            return Err(UpstreamError::Malformed);
        }
        reply.extend_from_slice(&chunk);
    }
    strip_padding(&mut reply).map_err(|_| UpstreamError::Malformed)?;
    if let Some(age) = age {
        age_ttls(&mut reply, age).map_err(|_| UpstreamError::Malformed)?;
    }
    Ok(reply)
}
