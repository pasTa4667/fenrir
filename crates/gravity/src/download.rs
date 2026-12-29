//! Conditional HTTP downloads (RFC 9110 §13), with bounds on every body.

use crate::{Error, MAX_SOURCE_BYTES};
use reqwest::{
    Client, Url,
    dns::{Addrs, Name, Resolve, Resolving},
    header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED},
};
use std::{
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

/// Last-good UTF-8 source and its conditional-request validators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cached {
    /// Adlist contents.
    pub body: String,
    /// Opaque ETag, sent only as a validated header.
    pub etag: Option<String>,
    /// HTTP Last-Modified date.
    pub modified: Option<String>,
}

impl Cached {
    /// Read one bounded cache envelope on a blocking worker.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let file = std::fs::File::open(path)?;
        let mut bytes = Vec::new();
        file.take(u64::try_from(MAX_SOURCE_BYTES + 16387).map_err(|_| Error::Limit)?)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_SOURCE_BYTES + 16386 {
            return Err(Error::Limit);
        }
        let text = String::from_utf8(bytes)?;
        let mut parts = text.splitn(3, '\n');
        let etag = parts.next().ok_or(Error::Cache)?.to_owned();
        let modified = parts.next().ok_or(Error::Cache)?.to_owned();
        let body = parts.next().ok_or(Error::Cache)?.to_owned();
        let cached = Self {
            body,
            etag: (!etag.is_empty()).then_some(etag),
            modified: (!modified.is_empty()).then_some(modified),
        };
        cached.validate()?;
        Ok(cached)
    }

    /// Atomically save only after parsing/compilation succeeded, off the runtime.
    pub fn save(&self, path: &Path) -> Result<(), Error> {
        self.validate()?;
        let text = format!(
            "{}\n{}\n{}",
            self.etag.as_deref().unwrap_or(""),
            self.modified.as_deref().unwrap_or(""),
            self.body
        );
        fenrir_blocklist::write_atomic(path, text.as_bytes())?;
        Ok(())
    }

    fn validate(&self) -> Result<(), Error> {
        if self.body.len() > MAX_SOURCE_BYTES {
            return Err(Error::Limit);
        }
        for value in [self.etag.as_deref(), self.modified.as_deref()]
            .into_iter()
            .flatten()
        {
            if value.len() > 8192
                || value.contains(['\r', '\n'])
                || reqwest::header::HeaderValue::from_str(value).is_err()
            {
                return Err(Error::Cache);
            }
        }
        Ok(())
    }
}

/// A list's host, and where to send its addresses; none = not found.
pub type Lookup = (String, oneshot::Sender<Vec<IpAddr>>);

/// Passes lookups to the daemon instead of the system's resolver, so list hosts don't leak past
/// an encrypted upstream.
struct Lookups(mpsc::Sender<Lookup>);

impl Resolve for Lookups {
    fn resolve(&self, name: Name) -> Resolving {
        let lookups = self.0.clone();
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            lookups.send((name.as_str().to_owned(), reply)).await?;
            let found = answer.await?;
            if found.is_empty() {
                return Err("the list's host wasn't found".into());
            }
            // Port 0: the URL's port.
            let found = found.into_iter().map(|ip| SocketAddr::new(ip, 0));
            Ok(Box::new(found) as Addrs)
        })
    }
}

/// Reusable HTTPS client; network requests happen only in `fetch`.
#[derive(Clone, Debug)]
pub struct Downloader {
    client: Client,
    limit: usize,
}

fn valid_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
}

/// Whether `url` may be downloaded: `http(s)://` and no credentials in it.
pub fn is_list_url(url: &str) -> bool {
    Url::parse(url).is_ok_and(|url| valid_url(&url))
}

impl Downloader {
    /// Bound bodies to `limit` (1..=64 MiB); use ADR-006's hybrid/classical AWS-LC provider.
    /// Whoever holds the other end of `lookups` finds the hosts. Reads the system's certificates, so
    /// don't call it on the DNS runtime.
    pub fn new(limit: usize, lookups: mpsc::Sender<Lookup>) -> Result<Self, Error> {
        if limit == 0 || limit > MAX_SOURCE_BYTES {
            return Err(Error::Limit);
        }
        fenrir_encrypted_upstream::tls_provider()?;
        let client = Client::builder()
            .no_proxy()
            .dns_resolver(Lookups(lookups))
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                let downgrade = attempt.previous().iter().any(|u| u.scheme() == "https")
                    && attempt.url().scheme() != "https";
                if attempt.previous().len() >= 3 || !valid_url(attempt.url()) || downgrade {
                    attempt.error("unsafe or excessive redirect")
                } else {
                    attempt.follow()
                }
            }))
            .build()?;
        Ok(Self { client, limit })
    }

    /// Fetch using last-good validators. Does not mutate disk or `cached` on failure.
    pub async fn fetch(&self, url: &str, cached: Option<&Cached>) -> Result<Cached, Error> {
        let url = Url::parse(url).map_err(|_| Error::Url)?;
        if !valid_url(&url) {
            return Err(Error::Url);
        }
        if let Some(c) = cached {
            c.validate()?;
        }
        for conditional in [true, false] {
            let mut request = self.client.get(url.clone());
            if conditional && let Some(c) = cached {
                if let Some(etag) = &c.etag {
                    request = request.header(IF_NONE_MATCH, etag);
                }
                if let Some(modified) = &c.modified {
                    request = request.header(IF_MODIFIED_SINCE, modified);
                }
            }
            let mut response = request.send().await?;
            if response.status() == 304 {
                if let Some(c) = cached {
                    return Ok(c.clone());
                }
                if conditional {
                    continue;
                }
            }
            if response.status() != 200 {
                return Err(Error::Status(response.status().as_u16()));
            }
            if response
                .content_length()
                .is_some_and(|n| n > self.limit as u64)
            {
                return Err(Error::Limit);
            }
            let validator = |name| {
                response
                    .headers()
                    .get(name)
                    .and_then(|h| h.to_str().ok())
                    .filter(|s| s.len() <= 8192)
                    .map(str::to_owned)
            };
            let (etag, modified) = (validator(ETAG), validator(LAST_MODIFIED));
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if bytes.len().saturating_add(chunk.len()) > self.limit {
                    return Err(Error::Limit);
                }
                bytes.extend_from_slice(&chunk);
            }
            return Ok(Cached {
                body: String::from_utf8(bytes)?,
                etag,
                modified,
            });
        }
        Err(Error::Status(304))
    }
}
