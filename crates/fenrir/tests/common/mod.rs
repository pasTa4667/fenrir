//! Shared by the end-to-end tests: a daemon with its own temporary data directory.

#![allow(
    clippy::unwrap_used,
    dead_code,
    reason = "test helpers: a panic is a failed test; each test binary uses a subset"
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use fenrir::{Config, Daemon, build_policy};

/// A fresh, empty directory under the system temp dir, unique per call.
pub fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fenrir-e2e-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Compiles the policy into a temporary data dir (unless the config sets one) and binds.
pub fn bind(config: &Config) -> anyhow::Result<Daemon> {
    let mut config = config.clone();
    if config.storage.data_dir == Config::default().storage.data_dir {
        config.storage.data_dir = temp_dir("data");
    }
    let policy = build_policy(&config)?;
    Daemon::bind(&config, policy)
}
