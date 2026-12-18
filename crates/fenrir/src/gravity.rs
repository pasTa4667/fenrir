//! Serialized gravity updates: async HTTP, off-runtime files/builds, complete snapshot swap.
use crate::Config;
use anyhow::{Context, ensure};
use arc_swap::ArcSwap;
use fenrir_blocklist::Blocklist;
use fenrir_gravity::{Cached, Downloader, MAX_SOURCE_BYTES};
use fenrir_policy::PolicySnapshot;
use fenrir_store::Managed;
use std::{
    fs,
    hash::{Hash, Hasher},
    io::Read,
    path::PathBuf,
    sync::Arc,
};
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
/// Prepare/promote one update. Caller owns the directory lock and serializes calls.
/// Sources retain stable store IDs; failures before publication preserve the live snapshot.
pub async fn update_gravity(
    config: Config,
    state: Managed,
    policy: Option<Arc<ArcSwap<PolicySnapshot>>>,
) -> anyhow::Result<Arc<Blocklist>> {
    let dir = config.storage.data_dir.clone();
    let cache_dir = dir.join("lists");
    let path = cache_dir.clone();
    tokio::task::spawn_blocking(move || fs::create_dir_all(path)).await??;
    let downloader = Downloader::new(MAX_SOURCE_BYTES)?;
    let mut sources = Vec::new();
    let mut staged = Staged(Vec::new());
    let mut total = 0usize;
    for list in state.adlists.iter().filter(|l| l.enabled) {
        let mut hash = std::hash::DefaultHasher::new();
        list.source.hash(&mut hash);
        let path = cache_dir.join(format!("{}-{:016x}.cache", list.id, hash.finish()));
        let body = if list.source.starts_with("http://") || list.source.starts_with("https://") {
            let path0 = path.clone();
            let cached = tokio::task::spawn_blocking(move || Cached::load(&path0).ok()).await?;
            match downloader.fetch(&list.source, cached.as_ref()).await {
                Ok(new) => new,
                Err(error) => {
                    tracing::warn!(%error,adlist=list.id,"download failed; trying last-good source");
                    cached.context("no last-good adlist available")?
                }
            }
        } else {
            let source = list.source.clone();
            let text = tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
                let mut bytes = Vec::new();
                fs::File::open(source)?
                    .take((MAX_SOURCE_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)?;
                ensure!(bytes.len() <= MAX_SOURCE_BYTES, "local adlist too large");
                Ok(String::from_utf8(bytes)?)
            })
            .await??;
            Cached {
                body: text,
                etag: None,
                modified: None,
            }
        };
        total = total.saturating_add(body.body.len());
        ensure!(
            total <= MAX_SOURCE_BYTES,
            "combined adlists exceed 64 MiB input budget"
        );
        let stage = path.with_extension("staged");
        let stage0 = stage.clone();
        let body = tokio::task::spawn_blocking(move || -> anyhow::Result<Cached> {
            body.save(&stage0)?;
            Ok(body)
        })
        .await??;
        staged.0.push(stage);
        sources.push((list.clone(), body.body));
    }
    let candidate = fenrir_gravity::compile(sources, dir.clone()).await?;
    let mapped = candidate.blocklist();
    let mapped0 = mapped.clone();
    let snapshot =
        tokio::task::spawn_blocking(move || crate::managed_policy(&config, &state, mapped0))
            .await??;
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        for stage in &staged.0 {
            fs::rename(stage, stage.with_extension("cache"))?;
        }
        candidate.publish(&dir.join("gravity.bin"))?;
        Ok(())
    })
    .await??;
    if let Some(policy) = policy {
        policy.store(Arc::new(snapshot));
    }
    Ok(mapped)
}
/// Offline update: acquires the same exclusive directory lock as serve.
pub fn gravity_update(config: Config) -> anyhow::Result<()> {
    let startup = crate::open_managed(&config)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build()?;
    let result = runtime.block_on(update_gravity(config, startup.state, None));
    startup.writer.shutdown()?;
    result.map(|_| ())
}
