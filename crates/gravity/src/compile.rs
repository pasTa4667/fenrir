//! Off-runtime candidate preparation; publication never changes a mapped inode.
use crate::{Error, MAX_ENTRIES, parse};
use fenrir_blocklist::{AdlistId, Blocklist, BlocklistBuilder, write_atomic};
use fenrir_store::Adlist;
use std::{
    collections::HashSet,
    fs::File,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Validated mapped candidate; dropping an unpublished one removes only its private file.
pub struct Candidate {
    path: PathBuf,
    blocklist: Arc<Blocklist>,
}
impl Candidate {
    /// Keep a reader alive across publication and future replacements.
    pub fn blocklist(&self) -> Arc<Blocklist> {
        self.blocklist.clone()
    }
    /// Atomically promote after the caller has built a complete replacement policy.
    /// The caller serializes directory writers. A sync error can occur after rename;
    /// the in-memory old mapping remains usable even in that case.
    pub fn publish(self, target: &Path) -> Result<(), Error> {
        if target.parent() != self.path.parent() {
            return Err(Error::Candidate);
        }
        std::fs::rename(&self.path, target)?;
        File::open(target.parent().ok_or(Error::Candidate)?)?.sync_all()?;
        Ok(())
    }
}
impl Drop for Candidate {
    fn drop(&mut self) {
        let path = self.path.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn_blocking(move || {
                let _ = std::fs::remove_file(path);
            });
        } else {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Parse/hash/sort/write/map one candidate on a blocking worker, never on the DNS runtime.
/// The daemon serializes calls; tokio's blocking-pool cap bounds total worker concurrency.
pub async fn compile(sources: Vec<(Adlist, String)>, dir: PathBuf) -> Result<Candidate, Error> {
    tokio::task::spawn_blocking(move || {
        let mut builder = BlocklistBuilder::new();
        let mut ids = HashSet::new();
        for (source, text) in sources {
            if !ids.insert(source.id) {
                return Err(Error::Candidate);
            }
            if !source.enabled {
                continue;
            }
            for (name, kind) in parse(&text, source.allow)?.entries {
                if builder.entries_added() >= MAX_ENTRIES {
                    return Err(Error::Limit);
                }
                builder.add(&name, kind, AdlistId(source.id))?;
            }
        }
        let bytes = builder.build()?;
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!(
            "gravity.candidate-{}-{}",
            std::process::id(),
            GENERATION.fetch_add(1, Ordering::Relaxed)
        ));
        // Reserve a fresh generation; never truncate even an unexpected preexisting file.
        File::options().write(true).create_new(true).open(&path)?;
        let prepared = (|| {
            write_atomic(&path, &bytes)?;
            Ok(Candidate {
                blocklist: Arc::new(Blocklist::open(&path)?),
                path: path.clone(),
            })
        })();
        if prepared.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        prepared
    })
    .await
    .map_err(|_| Error::Worker)?
}
