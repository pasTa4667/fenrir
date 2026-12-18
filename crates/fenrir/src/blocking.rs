//! Startup: list files → `gravity.bin` → policy snapshot (SPEC-daemon §10.3).
//!
//! Runs before the runtime starts, because it reads files and writes `gravity.bin`: blocking
//! I/O never runs on the DNS thread (SPEC §11). The snapshot is then shared through an
//! `ArcSwap`, so M4's gravity updates and M5's reload can replace it while queries run.

use std::fs;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Context;
use arc_swap::ArcSwap;
use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, BlocklistBuilder, write_atomic};
use fenrir_policy::{
    BlockingMode, EdeSetting, PolicyBuilder, PolicySnapshot, ReplySettings, SpecialDomains,
};
use tracing::{info, warn};

use crate::Config;
use crate::config::{AdlistKind, BlockingModeConfig, EdeConfig};
use crate::lists::parse_list;

/// The compiled blocklist's file name in the data directory.
const GRAVITY_FILE: &str = "gravity.bin";

pub(crate) fn policy_settings(config: &Config) -> PolicyBuilder {
    let blocking = &config.blocking;
    let mut policy = PolicyBuilder::new();
    policy
        .enabled(blocking.enabled)
        .special(SpecialDomains {
            mozilla_canary: blocking.special.mozilla_canary,
            icloud_private_relay: blocking.special.icloud_private_relay,
            designated_resolver: blocking.special.designated_resolver,
        })
        .reply(ReplySettings {
            mode: match blocking.mode {
                BlockingModeConfig::Null => BlockingMode::Null,
                BlockingModeConfig::Ip => BlockingMode::Ip,
                BlockingModeConfig::IpNodataAaaa => BlockingMode::IpNodataAaaa,
                BlockingModeConfig::NxDomain => BlockingMode::NxDomain,
                BlockingModeConfig::NoData => BlockingMode::NoData,
            },
            force4: blocking.force4,
            force6: blocking.force6,
            ttl: blocking.ttl,
            ede: match blocking.ede {
                EdeConfig::None => EdeSetting::None,
                EdeConfig::Code => EdeSetting::Code,
                EdeConfig::Text => EdeSetting::Text,
            },
        });
    policy
}

/// Compiles the configured list files into `<data_dir>/gravity.bin`, maps it, and builds
/// the policy snapshot. Fails on a missing list file or an invalid manual entry.
pub fn build_policy(config: &Config) -> anyhow::Result<Arc<ArcSwap<PolicySnapshot>>> {
    let start = Instant::now();
    let blocking = &config.blocking;
    let mut gravity = BlocklistBuilder::new();
    let (mut block, mut allow) = (AdlistSet::EMPTY, AdlistSet::EMPTY);
    let mut invalid = 0;
    for (index, list) in blocking.adlists.iter().enumerate() {
        // At most 1,024 adlists (validated with the config), so the id fits.
        let id = AdlistId(u16::try_from(index).context("too many adlists")?);
        match list.kind {
            AdlistKind::Block => block.insert(id),
            AdlistKind::Allow => allow.insert(id),
        }
        let text = fs::read_to_string(&list.path)
            .with_context(|| format!("reading list file {}", list.path.display()))?;
        let stats = parse_list(&text, list.kind, |name, kind| {
            gravity.add(name.as_str(), kind, id).is_ok()
        });
        if let Some((line, text)) = &stats.first_invalid {
            warn!(
                list = %list.path.display(),
                invalid = stats.invalid,
                first = %format_args!("line {line}: {text}"),
                "skipped invalid lines"
            );
        }
        invalid += stats.invalid;
    }
    let adlists = blocking.adlists.len();
    let bytes = gravity.build().context("compiling gravity")?;
    let dir = &config.storage.data_dir;
    fs::create_dir_all(dir).with_context(|| format!("creating data dir {}", dir.display()))?;
    let path = dir.join(GRAVITY_FILE);
    write_atomic(&path, &bytes).with_context(|| format!("writing {}", path.display()))?;
    let list = Blocklist::open(&path).with_context(|| format!("opening {}", path.display()))?;
    let entries = list.len();

    let mut policy = policy_settings(config);
    policy.gravity(Arc::new(list), block, allow);
    for name in &blocking.allow {
        policy.allow_exact(name).context("in blocking.allow")?;
    }
    for name in &blocking.deny {
        policy.deny_exact(name).context("in blocking.deny")?;
    }
    for pattern in &blocking.allow_regex {
        policy
            .allow_regex(pattern)
            .context("in blocking.allow_regex")?;
    }
    for pattern in &blocking.deny_regex {
        policy
            .deny_regex(pattern)
            .context("in blocking.deny_regex")?;
    }
    let snapshot = policy.build().context("building the policy")?;
    info!(
        entries,
        adlists,
        invalid,
        gravity_bytes = bytes.len(),
        build_ms = start.elapsed().as_millis(),
        enabled = blocking.enabled,
        "gravity loaded"
    );
    Ok(Arc::new(ArcSwap::from_pointee(snapshot)))
}
