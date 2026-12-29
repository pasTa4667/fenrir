//! One gravity update: async HTTP, off-runtime files and builds. The manager serializes updates and
//! publishes the policy (SPEC-daemon §13).
use crate::Resolver;
use anyhow::ensure;
use arc_swap::ArcSwap;
use fenrir_api::{ListResult, Outcome};
use fenrir_blocklist::Blocklist;
use fenrir_dns_wire::{NameBuf, QueryKey, addresses};
use fenrir_gravity::{Cached, Downloader, Lookup, MAX_SOURCE_BYTES};
use fenrir_policy::PolicySnapshot;
use fenrir_store::Adlist;
use fenrir_upstream::{Resolve, RouteId};
use std::{
    fs,
    hash::{Hash, Hasher},
    io::Read,
    path::PathBuf,
    sync::Arc,
};
use tokio::sync::mpsc;
use tracing::warn;
struct Staged(Vec<PathBuf>);
impl Drop for Staged {
    fn drop(&mut self) {
        let paths = std::mem::take(&mut self.0);
        let cleanup = move || {
            for path in paths {
                let _ = fs::remove_file(path);
            }
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(cleanup);
        } else {
            cleanup();
        }
    }
}
/// What one update produced.
pub struct Update {
    /// The new mapped gravity; `None` if every list was skipped, so the active one stays.
    pub gravity: Option<Arc<Blocklist>>,
    /// One result per list.
    pub lists: Vec<ListResult>,
}

/// Downloads `lists` and compiles them into `<dir>/gravity.bin`. A list that fails is replaced by
/// its saved copy, or skipped (SPEC-gravity, "Failing lists"). The caller owns the directory lock
/// and serializes calls. An error leaves the files as they were.
pub async fn update_gravity(
    dir: PathBuf,
    lists: Vec<Adlist>,
    lookups: mpsc::Sender<Lookup>,
) -> anyhow::Result<Update> {
    let cache_dir = dir.join("lists");
    let path = cache_dir.clone();
    tokio::task::spawn_blocking(move || fs::create_dir_all(path)).await??;
    let downloader = move || Downloader::new(MAX_SOURCE_BYTES, lookups);
    let downloader = tokio::task::spawn_blocking(downloader).await??;
    let mut results = Vec::new();
    let mut sources = Vec::new();
    let mut staged = Staged(Vec::new());
    let mut total = 0usize;
    for list in lists {
        let mut hash = std::hash::DefaultHasher::new();
        list.source.hash(&mut hash);
        if list.allow {
            // The same URL subscribed again as the other type must not reuse this copy.
            list.allow.hash(&mut hash);
        }
        let path = cache_dir.join(format!("{}-{:016x}.cache", list.id, hash.finish()));
        let saved = path.clone();
        let saved = tokio::task::spawn_blocking(move || Cached::load(&saved).ok()).await?;
        let (outcome, error, body) = match (fetch(&downloader, &list, saved.as_ref()).await, saved)
        {
            (Ok(new), Some(old)) if new == old => (Outcome::Unchanged, None, Some(new)),
            (Ok(new), _) => (Outcome::Updated, None, Some(new)),
            (Err(error), Some(old)) => (Outcome::Stale, Some(error), Some(old)),
            (Err(error), None) => (Outcome::Skipped, Some(error), None),
        };
        let error = error.map(|e| format!("{e:#}"));
        if let Some(error) = &error {
            warn!(
                adlist = list.id,
                source = list.source,
                ?outcome,
                error,
                "adlist failed"
            );
        }
        results.push(ListResult {
            id: list.id,
            source: list.source.clone(),
            outcome,
            error,
        });
        let Some(mut body) = body else { continue };
        total = total.saturating_add(body.body.len());
        ensure!(
            total <= MAX_SOURCE_BYTES,
            "combined adlists exceed 64 MiB input budget"
        );
        if outcome == Outcome::Updated {
            let stage = path.with_extension("staged");
            staged.0.push(stage.clone());
            body = tokio::task::spawn_blocking(move || body.save(&stage).map(|()| body)).await??;
        }
        sources.push((list, body.body));
    }
    if sources.is_empty() && !results.is_empty() {
        return Ok(Update {
            gravity: None,
            lists: results,
        });
    }
    let candidate = fenrir_gravity::compile(sources, dir.clone()).await?;
    let mapped = candidate.blocklist();
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        for stage in &staged.0 {
            fs::rename(stage, stage.with_extension("cache"))?;
        }
        candidate.publish(&dir.join("gravity.bin"))?;
        Ok(())
    })
    .await??;
    Ok(Update {
        gravity: Some(mapped),
        lists: results,
    })
}

/// Finds the hosts of adlists through Fenrir's own upstreams (SPEC-daemon §14), until every sender is
/// gone. It doesn't ask the policy, so no rule can block a list's host.
pub(crate) async fn look_up(
    resolver: Resolver,
    policy: Arc<ArcSwap<PolicySnapshot>>,
    mut lookups: mpsc::Receiver<Lookup>,
) {
    while let Some((host, reply)) = lookups.recv().await {
        let mut found = Vec::new();
        if let Ok(qname) = NameBuf::from_text(&host) {
            let route = RouteId(policy.load().route(&qname));
            for qtype in [1, 28] {
                let key = QueryKey {
                    qname: qname.clone(),
                    qtype,
                    qclass: 1,
                    dnssec_ok: false,
                    checking_disabled: false,
                };
                let mut out = Vec::new();
                if resolver.resolve(&key, route, &mut out).await.is_ok() {
                    found.extend(addresses(&out).unwrap_or_default());
                }
            }
        }
        // A download that gave up doesn't wait any more.
        let _ = reply.send(found);
    }
}

/// The current version of `list`, checked: a page that isn't a list is an error here, so it can't
/// fail the whole compilation.
async fn fetch(
    downloader: &Downloader,
    list: &Adlist,
    saved: Option<&Cached>,
) -> anyhow::Result<Cached> {
    let new = if fenrir_gravity::is_list_url(&list.source) {
        downloader.fetch(&list.source, saved).await?
    } else {
        let source = list.source.clone();
        tokio::task::spawn_blocking(move || read_file(&source)).await??
    };
    let allow = list.allow;
    let check = move || fenrir_gravity::parse(&new.body, allow).map(|_| new);
    Ok(tokio::task::spawn_blocking(check).await??)
}

/// A local list from the seed file.
fn read_file(source: &str) -> anyhow::Result<Cached> {
    let mut bytes = Vec::new();
    fs::File::open(source)?
        .take((MAX_SOURCE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_SOURCE_BYTES, "local adlist too large");
    Ok(Cached {
        body: String::from_utf8(bytes)?,
        etag: None,
        modified: None,
    })
}
