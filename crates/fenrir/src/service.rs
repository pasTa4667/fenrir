//! Production lifecycle: persistent state, scheduled gravity and acknowledged final history.
use crate::{Config, Daemon, managed_policy, open_managed, update_gravity};
use anyhow::Context;
use arc_swap::ArcSwap;
use fenrir_blocklist::{Blocklist, OpenError};
use fenrir_query_log::{Limits, Log};
use fenrir_store::{Managed, WriterHandle};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{
    runtime::{Builder, LocalOptions},
    signal::unix::{SignalKind, signal},
    sync::oneshot,
};

/// Own the data-directory lock/writer before starting the runtime; report final flush errors.
pub fn serve(config: Config) -> anyhow::Result<()> {
    let startup = open_managed(&config)?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(2)
        .build_local(LocalOptions::default())?;
    let result = runtime.block_on(async {
        let mut term = signal(SignalKind::terminate()).context("installing SIGTERM")?;
        let shutdown = async {
            tokio::select! {_ = term.recv()=>{},_ = tokio::signal::ctrl_c()=>{}}
        };
        run_services(config, startup.state, startup.writer.handle(), shutdown).await
    });
    // Runtime drop waits for any cancelled update's bounded blocking worker before lock release.
    drop(runtime);
    startup.writer.shutdown()?;
    result
}
async fn run_services(
    config: Config,
    state: Managed,
    writer: WriterHandle,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    let path = config.storage.data_dir.join("gravity.bin");
    let map = tokio::task::spawn_blocking(move || Blocklist::open(&path)).await?;
    let gravity = match map {
        Ok(map) => Arc::new(map),
        Err(OpenError::NotFound) => update_gravity(config.clone(), state.clone(), None).await?,
        Err(error) => return Err(error.into()),
    };
    let (c, s) = (config.clone(), state.clone());
    let snapshot = tokio::task::spawn_blocking(move || managed_policy(&c, &s, gravity)).await??;
    let policy = Arc::new(ArcSwap::from_pointee(snapshot));
    let maintenance = &config.maintenance;
    let (sink, log) = Log::new(Limits {
        ring: maintenance.query_ring,
        pending: maintenance.query_ring,
        ..Limits::default()
    })?;
    let daemon = Daemon::bind_managed(&config, policy.clone(), sink.clone(), &state)?;
    let (dns_tx, dns_rx) = oneshot::channel();
    let (log_tx, log_rx) = oneshot::channel();
    let mut dns = tokio::task::spawn_local(daemon.run_until(async {
        let _ = dns_rx.await;
    }));
    let logger = tokio::task::spawn_local(log.run(
        writer,
        Duration::from_secs(maintenance.flush_interval_secs),
        Duration::from_secs(u64::from(maintenance.retention_days) * 86400),
        async {
            let _ = log_rx.await;
        },
    ));
    let updates = async {
        loop {
            tokio::time::sleep(Duration::from_secs(
                config.maintenance.gravity_interval_secs,
            ))
            .await;
            if let Err(error) =
                update_gravity(config.clone(), state.clone(), Some(policy.clone())).await
            {
                tracing::warn!(%error,"gravity update failed; keeping active policy");
            }
        }
    };
    let unexpected = tokio::select! {_=shutdown=>false,_=updates=>true,_=&mut dns=>true};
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
