//! The one owner of live state (SPEC-daemon §13.1): managed entities, the mapped gravity, the
//! published policy and the resolver table.
//!
//! It handles one thing at a time, so an edit and a finished download can't overwrite each other.
//! Everything slow (compiling a policy, SQLite, HTTP) runs elsewhere and is awaited here.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context;
use arc_swap::ArcSwap;
use fenrir_api::{
    Blocking, Edit, Error, Explanation, Gravity, HistoryPage, HistoryQuery, LogPage, Outcome,
    Question, Request, Status, Top,
};
use fenrir_blocklist::{AdlistId, AdlistSet, Blocklist, OpenError};
use fenrir_dns_wire::NameBuf;
use fenrir_gravity::Lookup;
use fenrir_policy::{BlockReason, Decision, ForwardReason, PolicySnapshot};
use fenrir_query_log::{HeavyHitters, Log, Read};
use fenrir_store::{Database, Managed, WriterHandle, search_history};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tracing::{info, warn};

use crate::daemon::Table;
use crate::edit::{apply, domain};
use crate::gravity::{Update, look_up};
use crate::{Config, Resolver, managed_policy, update_gravity};

/// The first retry after an update with a failed list; it doubles up to the regular interval.
const FIRST_RETRY: Duration = Duration::from_secs(60);
/// Most events in one answer.
const MAX_ROWS: usize = 1000;
/// How long a history search may take.
const SEARCH_TIME: Duration = Duration::from_secs(5);

/// Owns the live state.
pub struct Manager {
    started: Instant,
    config: Config,
    state: Managed,
    gravity: Arc<Blocklist>,
    policy: Arc<ArcSwap<PolicySnapshot>>,
    resolver: Resolver,
    writer: WriterHandle,
    log: mpsc::Sender<Read>,
    /// SIGHUP: read the config file again.
    hangup: Signal,
    /// `blocking.enabled` from the API instead of the config, and until when.
    switch: Option<(bool, Option<Instant>)>,
    /// The last history search, maybe still running.
    search: Option<JoinHandle<()>>,
    /// The running update, if any. Dropping the manager cancels it.
    update: JoinSet<anyhow::Result<Update>>,
    /// Where updates send the hosts they need to find.
    lookups: mpsc::Sender<Lookup>,
    /// The adlists the running update compiles.
    updating: AdlistSet,
    /// A list was added or enabled during the running update: do one more.
    rerun: bool,
    next_update: Instant,
    retry: Duration,
    /// What `fenrir status` shows of the last update.
    last: Gravity,
}

impl Manager {
    /// Maps the last gravity and builds the first policy. Without a usable gravity it starts with
    /// an empty one and an update at once, so DNS never waits for a download (SPEC-daemon §13.3).
    pub async fn new(
        config: Config,
        state: Managed,
        writer: WriterHandle,
        log: mpsc::Sender<Read>,
    ) -> anyhow::Result<Self> {
        let path = config.storage.data_dir.join("gravity.bin");
        let opened = tokio::task::spawn_blocking(move || Blocklist::open(&path)).await?;
        let now = Instant::now();
        let (gravity, next_update) = match opened {
            Ok(gravity) => (gravity, now + interval(&config)),
            Err(error) => {
                if !matches!(error, OpenError::NotFound) {
                    warn!(%error, "gravity.bin is unusable");
                }
                warn!("no gravity yet: adlists don't block until the first update is done");
                (Blocklist::empty(), now)
            }
        };
        let gravity = Arc::new(gravity);
        let policy = build(config.clone(), &state, &gravity).await?;
        let resolver = Resolver::new(&config.upstream, &state.routes).await?;
        let policy = Arc::new(ArcSwap::new(policy));
        let (lookups, inbox) = mpsc::channel(1);
        tokio::task::spawn_local(look_up(resolver.clone(), policy.clone(), inbox));
        Ok(Self {
            started: now,
            config,
            state,
            gravity,
            policy,
            resolver,
            writer,
            log,
            hangup: signal(SignalKind::hangup())?,
            switch: None,
            search: None,
            update: JoinSet::new(),
            lookups,
            updating: AdlistSet::EMPTY,
            rerun: false,
            next_update,
            retry: FIRST_RETRY,
            last: Gravity::default(),
        })
    }

    /// The published policy, for the pipeline.
    pub fn policy(&self) -> Arc<ArcSwap<PolicySnapshot>> {
        self.policy.clone()
    }

    /// The resolver table, for the pipeline.
    pub fn resolver(&self) -> Resolver {
        self.resolver.clone()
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
                Some(()) = self.hangup.recv() => match self.reload().await {
                    Ok(()) => info!("config reloaded"),
                    Err(error) => {
                        let error = format!("{error:#}");
                        warn!(error, "config not reloaded; nothing changed");
                    }
                },
                () = until(self.switch.and_then(|s| s.1)) => {
                    // The state is valid, so this can't fail.
                    let _ = self.set_blocking(None).await;
                }
            }
        }
    }

    /// Applies `[upstream]` and `[blocking]` from the config file (SPEC-daemon §13.4).
    async fn reload(&mut self) -> anyhow::Result<()> {
        let path = self.config.path.clone();
        let new = tokio::task::spawn_blocking(move || Config::load(&path)).await??;
        let config = Config {
            upstream: new.upstream.clone(),
            blocking: new.blocking.clone(),
            ..self.config.clone()
        };
        if config != new {
            warn!("only [upstream] and [blocking] are reloaded; the rest needs a restart");
        }
        let ready = self.prepare(&config, &self.state, &self.gravity).await?;
        self.config = config;
        self.publish(ready);
        Ok(())
    }

    /// The client may be gone by the time there's an answer; that's fine.
    async fn answer(&mut self, request: Request) {
        match request {
            Request::Status(reply) => {
                let mut status = self.status();
                self.read_log(move |log| {
                    count(&mut status, log);
                    drop(reply.send(Ok(status)));
                });
            }
            Request::State(reply) => drop(reply.send(Ok(self.state.clone()))),
            Request::Edit(edit, reply) => drop(reply.send(self.edit(edit).await)),
            Request::Explain(question, reply) => drop(reply.send(self.explain(&question))),
            Request::Log(query, reply) => self.read_log(move |log| {
                let (next, missed, events) = log.recent(query.after, query.limit.min(MAX_ROWS));
                drop(reply.send(Ok(LogPage {
                    next,
                    missed,
                    events,
                })));
            }),
            Request::History(query, reply) => {
                // One at a time: the blocking pool's other thread is for edits and gravity.
                if self.search.as_ref().is_some_and(|s| !s.is_finished()) {
                    let busy = Error::new(503, "another search is running");
                    return drop(reply.send(Err(busy)));
                }
                let dir = self.config.storage.data_dir.clone();
                let search = move || drop(reply.send(search(&dir, &query)));
                self.search = Some(tokio::task::spawn_blocking(search));
            }
            Request::Blocking(wanted, reply) => {
                let end = wanted.for_secs.map(Duration::from_secs);
                let end = end.and_then(|time| Instant::now().checked_add(time));
                let differs = wanted.enabled != self.config.blocking.enabled;
                let switch = differs.then_some((wanted.enabled, end));
                let set = self.set_blocking(switch).await;
                let set = set.map(|()| self.blocking());
                drop(reply.send(set.map_err(|e| Error::new(500, format!("{e:#}")))));
            }
            Request::Gravity(reply) => {
                if self.update.is_empty() {
                    self.start_update();
                }
                // If another run follows because a list was added, only that one has it.
                let run = self.last.run + 1 + u64::from(self.rerun);
                drop(reply.send(Ok(run)));
            }
        }
    }

    /// Has the query log's task run `read`. If it's too busy, the reply in it is dropped, and the
    /// API answers 503.
    fn read_log(&self, read: impl FnOnce(&Log) + 'static) {
        drop(self.log.try_send(Box::new(read)));
    }

    /// Everything but the query log's part.
    fn status(&self) -> Status {
        Status {
            version: env!("CARGO_PKG_VERSION").into(),
            uptime_secs: self.started.elapsed().as_secs(),
            blocking: self.blocking(),
            gravity: Gravity {
                entries: self.gravity.len(),
                running: !self.update.is_empty(),
                ..self.last.clone()
            },
            upstreams: self.resolver.status(),
            ..Status::default()
        }
    }

    fn blocking(&self) -> Blocking {
        let (enabled, end) = self.switch.unwrap_or((self.config.blocking.enabled, None));
        Blocking {
            enabled,
            for_secs: end.map(|end| (end - Instant::now()).as_secs()),
        }
    }

    /// Edits and gravity updates keep the switch (SPEC-daemon §13.3).
    async fn set_blocking(
        &mut self,
        switch: Option<(bool, Option<Instant>)>,
    ) -> anyhow::Result<()> {
        self.switch = switch;
        let ready = self.prepare(&self.config, &self.state, &self.gravity);
        let ready = ready.await?;
        self.publish(ready);
        Ok(())
    }

    /// Asks the live policy, exactly like a query would (SPEC-api §5).
    fn explain(&self, question: &Question) -> Result<Explanation, Error> {
        let name = NameBuf::from_text(&domain(&question.name)?);
        let name = name.map_err(|e| Error::new(400, e.to_string()))?;
        let client = question.client.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
        let policy = self.policy.load();
        // Rules are compiled in the state's order, so an index means the same in both.
        let regex = |kind, index: u32| {
            let mut rules = self.state.domains.iter().filter(|d| d.kind == kind);
            let rule = rules.nth(usize::try_from(index).unwrap_or(usize::MAX));
            rule.map(|d| d.name.clone()).into_iter().collect()
        };
        let lists = |allow| {
            let found = policy.adlists(client, &name);
            let lists = self.state.adlists.iter();
            let lists = lists.filter(|l| l.allow == allow && found.contains(AdlistId(l.id)));
            lists.map(|l| l.source.clone()).collect()
        };
        let exact = || vec![name.as_str().to_owned()];
        let decision = policy.decide(client, &name, question.qtype);
        let (reason, rules) = match decision {
            Decision::Forward(ForwardReason::Disabled) => ("blocking is off", vec![]),
            Decision::Forward(ForwardReason::ExactAllow) => ("allowed by name", exact()),
            Decision::Forward(ForwardReason::RegexAllow(i)) => ("allowed by a regex", regex(2, i)),
            Decision::Forward(ForwardReason::Antigravity) => ("on an allowlist", lists(true)),
            Decision::Forward(ForwardReason::NotListed) => ("on no list", vec![]),
            Decision::Block(BlockReason::Special(_)) => ("a special domain", vec![]),
            Decision::Block(BlockReason::ExactDeny) => ("denied by name", exact()),
            Decision::Block(BlockReason::Gravity) => ("on a blocklist", lists(false)),
            Decision::Block(BlockReason::RegexDeny(i)) => ("denied by a regex", regex(3, i)),
        };
        Ok(Explanation {
            blocked: matches!(decision, Decision::Block(_)),
            reason: reason.into(),
            rules,
        })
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
        let ready = self.prepare(&self.config, &state, &self.gravity).await;
        let ready = ready.map_err(|e| Error::new(400, format!("{e:#}")))?;
        self.save(state.clone())
            .await
            .map_err(|e| Error::new(503, format!("not saved: {e:#}")))?;
        self.state = state;
        self.publish(ready);
        if fetch {
            self.request_update();
        }
        Ok(true)
    }

    /// Builds everything queries use, without publishing it.
    async fn prepare(
        &self,
        config: &Config,
        state: &Managed,
        gravity: &Arc<Blocklist>,
    ) -> anyhow::Result<(Arc<PolicySnapshot>, Table)> {
        let mut config = config.clone();
        if let Some((enabled, _)) = self.switch {
            config.blocking.enabled = enabled;
        }
        let table = self.resolver.table(&config.upstream, &state.routes).await?;
        Ok((build(config, state, gravity).await?, table))
    }

    /// Not `async`, so no query sees a new route without its resolver.
    fn publish(&self, (policy, table): (Arc<PolicySnapshot>, Table)) {
        self.policy.store(policy);
        self.resolver.set(table);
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
        let update = update_gravity(dir, lists, self.lookups.clone());
        self.update.spawn_local(update);
    }

    /// Publishes the new gravity with the state as it is now, not as it was at the start.
    async fn finish_update(&mut self, result: anyhow::Result<Update>) {
        self.updating = AdlistSet::EMPTY;
        self.last.run += 1;
        let result = match result {
            Ok(update) => {
                self.last.lists = update.lists;
                match update.gravity {
                    Some(gravity) => {
                        let ready = self.prepare(&self.config, &self.state, &gravity).await;
                        ready.map(|ready| {
                            self.publish(ready);
                            self.gravity = gravity;
                        })
                    }
                    None => Ok(()),
                }
            }
            Err(error) => Err(error),
        };
        self.last.error = result.err().map(|e| format!("{e:#}"));
        if let Some(error) = &self.last.error {
            warn!(error, "gravity update failed; keeping the active policy");
        }
        let failed = |o| matches!(o, Outcome::Stale | Outcome::Skipped);
        let mut wait = interval(&self.config);
        if self.last.error.is_some() || self.last.lists.iter().any(|l| failed(l.outcome)) {
            wait = wait.min(self.retry);
            self.retry = wait * 2;
        } else {
            self.retry = FIRST_RETRY;
        }
        self.next_update = Instant::now() + wait;
        if self.rerun {
            self.start_update();
        }
    }
}

/// Builds the complete policy on the blocking pool.
async fn build(
    config: Config,
    state: &Managed,
    gravity: &Arc<Blocklist>,
) -> anyhow::Result<Arc<PolicySnapshot>> {
    let (state, gravity) = (state.clone(), gravity.clone());
    let build = move || managed_policy(&config, &state, gravity).map(Arc::new);
    tokio::task::spawn_blocking(build).await?
}

/// Adds the query log's numbers.
fn count(status: &mut Status, log: &Log) {
    fn top<T: Eq + Clone + ToString>(names: &HeavyHitters<T>) -> Vec<Top> {
        let top = names.top().into_iter().take(10);
        let entry = |(name, count, error): (T, u64, u64)| Top {
            name: name.to_string(),
            count,
            error,
        };
        top.map(entry).collect()
    }
    let stats = log.stats();
    status.queries = stats.statuses;
    status.top_domains = top(&stats.domains);
    status.top_blocked = top(&stats.blocked);
    status.top_clients = top(&stats.clients);
    status.log_dropped = log.dropped();
}

/// Searches `queries.db`, off the runtime.
fn search(dir: &Path, query: &HistoryQuery) -> Result<HistoryPage, Error> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = i64::try_from(now.unwrap_or_default().as_millis()).unwrap_or(i64::MAX);
    let since = query.since.unwrap_or(now - 86_400_000);
    let limit = query.limit.map_or(MAX_ROWS, |limit| limit.min(MAX_ROWS));
    let deadline = std::time::Instant::now() + SEARCH_TIME;
    let found = Database::reader(dir, true).and_then(|db| {
        let until = query.until.unwrap_or(now);
        search_history(&db, since, until, limit, deadline, |row| query.matches(row))
    });
    let (events, complete) = found.map_err(|e| Error::new(500, e.to_string()))?;
    Ok(HistoryPage { complete, events })
}

async fn until(end: Option<Instant>) {
    match end {
        Some(end) => tokio::time::sleep_until(end).await,
        None => std::future::pending().await,
    }
}

fn interval(config: &Config) -> Duration {
    Duration::from_secs(config.maintenance.gravity_interval_secs)
}
