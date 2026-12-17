//! `fenrir`: the daemon (`fenrir serve`) and, from M5, the CLI that talks to its HTTP API.

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use fenrir::Config;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about = "Pi-hole-style DNS sinkhole")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the DNS server.
    Serve {
        /// Path to the TOML config file.
        #[arg(long)]
        config: PathBuf,
    },
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Serve { config: path } => {
            let config = Config::load(&path)?;
            init_tracing(&config.log.level)?;
            info!(config = %path.display(), "fenrir {}", env!("CARGO_PKG_VERSION"));
            fenrir::serve(config)
        }
    }
}

/// Logs to stderr. `RUST_LOG` wins over the config's `log.level`.
fn init_tracing(level: &str) -> anyhow::Result<()> {
    let filter = match EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(_) => {
            EnvFilter::try_new(level).with_context(|| format!("invalid log.level {level:?}"))?
        }
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    Ok(())
}
