//! `fenrir`: the daemon (`fenrir serve`) and the CLI that talks to its local HTTP API.

mod cli;

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use fenrir::Config;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(version, about = "Pi-hole-style DNS sinkhole")]
struct Cli {
    /// Path to the TOML config file
    #[arg(long, global = true, default_value = "/etc/fenrir/fenrir.toml")]
    config: PathBuf,
    /// Print the daemon's answer as JSON
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the DNS server
    Serve,
    /// Manage compiled adlists offline (daemon must be stopped)
    Gravity {
        #[command(subcommand)]
        command: GravityCommand,
    },
    #[command(flatten)]
    Client(cli::Command),
}

#[derive(Subcommand)]
enum GravityCommand {
    /// Download/compile lists under an exclusive data-directory lock
    Update,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::Serve => {
            init_tracing(&config.log.level)?;
            info!(config = %cli.config.display(), "fenrir {}", env!("CARGO_PKG_VERSION"));
            fenrir::serve(config)
        }
        Command::Gravity {
            command: GravityCommand::Update,
        } => {
            init_tracing(&config.log.level)?;
            fenrir::gravity_update(config)
        }
        Command::Client(command) => cli::run(command, &config, cli.json),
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
