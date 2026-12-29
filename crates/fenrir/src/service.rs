//! Production lifecycle: persistent state, scheduled gravity and acknowledged final history.
use crate::{Config, Daemon, Manager, open_managed};
use anyhow::Context;
use fenrir_query_log::{Limits, Log};
use fenrir_store::{Managed, WriterHandle};
use std::{
    fs,
    future::Future,
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::Duration,
};
use tokio::{
    net::TcpListener,
    runtime::{Builder, LocalOptions},
    signal::unix::{SignalKind, signal},
    sync::{mpsc, oneshot},
};

/// API requests waiting for the manager; beyond it the API answers 503 (SPEC-api §7).
const REQUEST_QUEUE: usize = 16;

/// Own the data-directory lock/writer before starting the runtime; report final flush errors.
pub fn serve(config: Config) -> anyhow::Result<()> {
    anyhow::ensure!(
        !nix::unistd::geteuid().is_root(),
        "fenrir serve doesn't run as root. Use the systemd unit (deploy/README.md) or another user; \
         in a container, --user"
    );
    let startup = open_managed(&config)?;
    let token = write_token(&config.storage.data_dir).context("writing cli.token")?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build_local(LocalOptions::default())?;
    let result = runtime.block_on(async {
        let mut term = signal(SignalKind::terminate()).context("installing SIGTERM")?;
        let shutdown = async {
            tokio::select! {_ = term.recv()=>{},_ = tokio::signal::ctrl_c()=>{}}
        };
        run_services(
            config,
            startup.state,
            startup.writer.handle(),
            token,
            shutdown,
        )
        .await
    });
    // Runtime drop waits for any cancelled update's bounded blocking worker before lock release.
    drop(runtime);
    startup.writer.shutdown()?;
    result
}
/// A new token for each start (ADR-009): whoever can read the data directory may use the API.
fn write_token(dir: &Path) -> io::Result<String> {
    let token: String = rand::random::<[u8; 32]>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let path = dir.join("cli.token");
    // A new file, so an old one's owner or mode can't survive.
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = fs::File::options();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(token.as_bytes())?;
    Ok(token)
}
async fn run_services(
    config: Config,
    state: Managed,
    writer: WriterHandle,
    token: String,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let (log_reads, reads) = mpsc::channel(REQUEST_QUEUE);
    // DNS starts first: a gravity update never holds it up (SPEC-daemon §13.3).
    let manager = Manager::new(config.clone(), state, writer.clone(), log_reads).await?;
    let maintenance = &config.maintenance;
    let (sink, log) = Log::new(Limits {
        ring: maintenance.query_ring,
        pending: maintenance.query_ring,
        ..Limits::default()
    })?;
    let daemon = Daemon::bind(&config, manager.policy(), sink.clone(), manager.resolver())?;
    let address = (Ipv4Addr::LOCALHOST, config.api.port);
    let listener = TcpListener::bind(address).await;
    let listener = listener.with_context(|| format!("binding the API to {address:?}"))?;
    let (dns_tx, dns_rx) = oneshot::channel();
    let (log_tx, log_rx) = oneshot::channel();
    let mut dns = tokio::task::spawn_local(daemon.run_until(async {
        let _ = dns_rx.await;
    }));
    let logger = tokio::task::spawn_local(log.run(
        writer,
        Duration::from_secs(maintenance.flush_interval_secs),
        Duration::from_secs(u64::from(maintenance.retention_days) * 86400),
        reads,
        async {
            let _ = log_rx.await;
        },
    ));
    let (requests, inbox) = mpsc::channel(REQUEST_QUEUE);
    // Dropping these two at shutdown stops the API at once; DNS drains.
    let unexpected = tokio::select! {
        _ = shutdown => false,
        () = manager.run(inbox) => true,
        _ = fenrir_api::serve(listener, token, requests) => true,
        _ = &mut dns => true,
    };
    let _ = dns_tx.send(());
    if !unexpected {
        (&mut dns).await?;
    }
    sink.close();
    let _ = log_tx.send(());
    let stats = logger.await??;
    tracing::info!(
        queries = stats.total,
        intake_dropped = sink.dropped(),
        write_failures = stats.write_failures,
        intern_dropped = stats.intern_dropped,
        persistence_dropped = stats.persistence_dropped,
        "history drained; shutting down"
    );
    anyhow::ensure!(!unexpected, "DNS service stopped unexpectedly");
    Ok(())
}
