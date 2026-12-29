//! The one owner of live state (SPEC-daemon §13.1): managed entities, the mapped gravity and the
//! published policy.
//!
//! It handles one thing at a time, so an edit and a finished download can't overwrite each other.
//! Everything slow (compiling a policy, SQLite, HTTP) runs elsewhere and is awaited here.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwap;
use fenrir_api::{Edit, Error, Request};
use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist};
use fenrir_policy::PolicySnapshot;
use fenrir_store::{Managed, WriterHandle};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::warn;

use crate::edit::apply;
use crate::{Config, managed_policy, update_gravity};

/// Owns the live state. Create it with the state the published policy was built from.
pub struct Manager {
    config: Config,
    state: Managed,
    gravity: Arc<Blocklist>,
    policy: Arc<ArcSwap<PolicySnapshot>>,
    writer: WriterHandle,
    /// The running update, if any. Dropping the manager cancels it.
    update: JoinSet<anyhow::Result<Arc<Blocklist>>>,
    /// The adlists the running update compiles.
    updating: AdlistSet,
    /// A list was added or enabled during the running update: do one more.
    rerun: bool,
    next_update: Instant,
}

impl Manager {
    /// A manager for `state` and `gravity`, which `policy` was built from.
    pub fn new(
        config: Config,
        state: Managed,
        gravity: Arc<Blocklist>,
        policy: Arc<ArcSwap<PolicySnapshot>>,
        writer: WriterHandle,
    ) -> Self {
        let next_update = Instant::now() + interval(&config);
        Self {
            config,
            state,
            gravity,
            policy,
            writer,
            update: JoinSet::new(),
            updating: AdlistSet::EMPTY,
            rerun: false,
            next_update,
        }
    }

    /// Serves `requests` and scheduled updates until cancelled.
    pub async fn run(mut self, mut requests: mpsc::Receiver<Request>) {
        loop {
            tokio::select! {
                Some(request) = requests.recv() => self.answer(request).await,
                Some(done) = self.update.join_next() => {
                    self.finish_update(done.map_err(anyhow::Error::from).flatten()).await;
                }
                () = tokio::time::sleep_until(self.next_update), if self.update.is_empty() => {
                    self.start_update();
                }
            }
        }
    }

    /// The client may be gone by the time there's an answer; that's fine.
    async fn answer(&mut self, request: Request) {
        match request {
            Request::State(reply) => drop(reply.send(Ok(self.state.clone()))),
            Request::Edit(edit, reply) => drop(reply.send(self.edit(edit).await)),
        }
    }

    /// Apply to a copy, validate, save, publish: a failure at any step changes nothing.
    async fn edit(&mut self, edit: Edit) -> Result<bool, Error> {
        let fetch = matches!(
            edit,
            Edit::AddAdlist { .. } | Edit::SetAdlist { enabled: true, .. }
        );
        let mut state = self.state.clone();
        let taken = self.gravity.adlists() | self.updating;
        if !apply(&mut state, edit, &taken)? {
            return Ok(false);
        }
        let policy = self.prepare(&state, &self.gravity).await;
        let policy = policy.map_err(|e| Error::new(400, format!("{e:#}")))?;
        self.save(state.clone())
            .await
            .map_err(|e| Error::new(503, format!("not saved: {e:#}")))?;
        self.state = state;
        self.policy.store(policy);
        if fetch {
            self.request_update();
        }
        Ok(true)
    }

    /// Builds the complete policy on the blocking pool.
    async fn prepare(
        &self,
        state: &Managed,
        gravity: &Arc<Blocklist>,
    ) -> anyhow::Result<Arc<PolicySnapshot>> {
        let (config, state, gravity) = (self.config.clone(), state.clone(), gravity.clone());
        let build = move || managed_policy(&config, &state, gravity).map(Arc::new);
        tokio::task::spawn_blocking(build).await?
    }

    async fn save(&self, state: Managed) -> anyhow::Result<()> {
        let committed = self.writer.replace(state, false)?;
        committed.await.context("the store has stopped")??;
        Ok(())
    }

    /// Starts an update, or has one more follow the running one.
    fn request_update(&mut self) {
        if self.update.is_empty() {
            self.start_update();
        } else {
            self.rerun = true;
        }
    }

    /// Works on a copy of the adlists, so edits don't wait for downloads.
    fn start_update(&mut self) {
        self.rerun = false;
        let lists = self.state.adlists.iter().filter(|l| l.enabled);
        let lists: Vec<_> = lists.cloned().collect();
        self.updating = lists.iter().map(|l| AdlistId(l.id)).collect();
        let dir = self.config.storage.data_dir.clone();
        self.update.spawn_local(update_gravity(dir, lists));
    }

    /// Publishes the new gravity with the state as it is now, not as it was at the start.
    async fn finish_update(&mut self, result: anyhow::Result<Arc<Blocklist>>) {
        let published = match result {
            Ok(gravity) => self.prepare(&self.state, &gravity).await.map(|policy| {
                self.policy.store(policy);
                self.gravity = gravity;
            }),
            Err(error) => Err(error),
        };
        if let Err(error) = published {
            warn!(
                error = format!("{error:#}"),
                "gravity update failed; keeping the active policy"
            );
        }
        self.updating = AdlistSet::EMPTY;
        self.next_update = Instant::now() + interval(&self.config);
        if self.rerun {
            self.start_update();
        }
    }
}

fn interval(config: &Config) -> Duration {
    Duration::from_secs(config.maintenance.gravity_interval_secs)
}
