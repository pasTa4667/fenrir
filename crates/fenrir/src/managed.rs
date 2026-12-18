//! Offline managed bootstrap and snapshot compilation; no disk work on DNS tasks.
use crate::{Config, config::AdlistKind};
use anyhow::{Context, ensure};
use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist};
use fenrir_policy::{ClientGroups, PolicySnapshot};
use fenrir_store::{Database, Managed, Writer, read_managed};
use std::{
    fs::{self, File},
    sync::Arc,
};
/// Owns the data-directory lock, writer and validated managed snapshot.
pub struct ManagedStartup {
    /// Explicit shutdown/join is required off the runtime.
    pub writer: Writer,
    /// Keep open while serving; never unlink this file while another process could start.
    pub lock: File,
    /// Stable entities loaded from SQLite, not reapplied TOML.
    pub state: Managed,
}
/// Open and seed once before starting the runtime. Never destroys or overwrites old state.
pub fn open_managed(config: &Config) -> anyhow::Result<ManagedStartup> {
    let dir = &config.storage.data_dir;
    fs::create_dir_all(dir)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("daemon.lock"))?;
    lock.try_lock()
        .context("another Fenrir process owns the data directory")?;
    let writer = Writer::open(dir, 8)?;
    let result = (|| {
        let reader = Database::reader(dir, false)?;
        let seeded: i64 =
            reader.query_row("SELECT count(*) FROM meta WHERE key='seeded'", [], |r| {
                r.get(0)
            })?;
        if seeded == 0 {
            let state = seed(config)?;
            managed_policy(config, &state, Arc::new(Blocklist::empty()))?;
            writer
                .replace(state, true)?
                .blocking_recv()
                .context("store seed reply closed")??;
        }
        let state = read_managed(&reader)?;
        managed_policy(config, &state, Arc::new(Blocklist::empty()))?;
        Ok(state)
    })();
    match result {
        Ok(state) => Ok(ManagedStartup {
            writer,
            lock,
            state,
        }),
        Err(error) => {
            writer.shutdown()?;
            Err(error)
        }
    }
}
fn seed(config: &Config) -> anyhow::Result<Managed> {
    if let Some(path) = &config.storage.seed {
        let mut state: Managed = toml::from_str(&fs::read_to_string(path)?)?;
        for list in &mut state.adlists {
            if !list.source.starts_with("http://") && !list.source.starts_with("https://") {
                list.source = path
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .join(&list.source)
                    .to_string_lossy()
                    .into_owned();
            }
        }
        return Ok(state);
    }
    let mut state = Managed::default();
    for (i, list) in config.blocking.adlists.iter().enumerate() {
        state.adlists.push(fenrir_store::Adlist {
            id: u16::try_from(i)?,
            source: list.path.to_string_lossy().into_owned(),
            allow: list.kind == AdlistKind::Allow,
            groups: 1,
            enabled: true,
        });
    }
    for (kind, entries) in [
        (0, &config.blocking.allow),
        (1, &config.blocking.deny),
        (2, &config.blocking.allow_regex),
        (3, &config.blocking.deny_regex),
    ] {
        for name in entries {
            state.domains.push(fenrir_store::Domain {
                id: u32::try_from(state.domains.len())?,
                kind,
                name: name.clone(),
                groups: 1,
            });
        }
    }
    Ok(state)
}
/// Build a complete immutable policy from stable managed state and a mapped gravity candidate.
/// Call on a blocking worker, or before the runtime exists.
pub fn managed_policy(
    config: &Config,
    state: &Managed,
    gravity: Arc<Blocklist>,
) -> anyhow::Result<PolicySnapshot> {
    ensure!(state.groups.iter().all(|g| g.id < 63), "invalid group id");
    let enabled = state
        .groups
        .iter()
        .filter(|g| g.enabled)
        .fold(0, |mask, g| mask | (1u64 << g.id));
    let mut groups = ClientGroups::new(enabled);
    for c in &state.clients {
        groups.client(&c.network, c.groups)?;
    }
    let (mut block, mut allow) = (AdlistSet::EMPTY, AdlistSet::EMPTY);
    for list in &state.adlists {
        if !list.enabled {
            continue;
        }
        let id = AdlistId(list.id);
        groups.adlist(id, list.groups)?;
        if list.allow {
            allow.insert(id);
        } else {
            block.insert(id);
        }
    }
    let mut builder = crate::blocking::policy_settings(config);
    builder.client_groups(groups).gravity(gravity, block, allow);
    for d in &state.domains {
        builder.manual(d.kind, &d.name, d.groups)?;
    }
    for r in &state.records {
        builder.local(&r.name, r.rrtype, &r.value, r.ttl)?;
    }
    for r in &state.routes {
        let servers: Result<Vec<std::net::SocketAddr>, _> =
            r.servers.lines().map(str::parse).collect();
        let servers = servers?;
        ensure!(
            !servers.is_empty() && servers.len() <= 255,
            "route needs 1..255 numeric upstreams"
        );
        builder.route(&r.suffix, u16::from(r.id))?;
    }
    Ok(builder.build()?)
}
