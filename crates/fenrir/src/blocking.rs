//! The `[blocking]` settings of the config as policy settings (SPEC-daemon §10.1).

use fenrir_policy::{BlockingMode, EdeSetting, PolicyBuilder, ReplySettings, SpecialDomains};

use crate::Config;
use crate::config::{BlockingModeConfig, EdeConfig};

/// A policy builder with everything but the lists and rules.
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
