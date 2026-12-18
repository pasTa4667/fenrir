//! Bounded command ingress; SQLite lives only on the writer thread.

use crate::{Database, Error, HistoryRow, Managed};
use std::{
    path::Path,
    sync::mpsc::{self, SyncSender},
    thread::{self, JoinHandle},
};
use tokio::sync::oneshot;

/// Awaitable command result. Cancellation never cancels a queued write.
pub type Pending<T> = oneshot::Receiver<Result<T, Error>>;

enum Command {
    Replace(Managed, bool, oneshot::Sender<Result<bool, Error>>),
    History(Vec<HistoryRow>, i64, oneshot::Sender<Result<(), Error>>),
    Shutdown,
}

/// Cloneable, non-blocking writer ingress; safe to use on the DNS runtime.
#[derive(Clone, Debug)]
pub struct WriterHandle(SyncSender<Command>);

impl WriterHandle {
    /// Queue a validated managed replacement/initial seed. Await the result to know it committed.
    pub fn replace(&self, state: Managed, seed: bool) -> Result<Pending<bool>, Error> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::Replace(state, seed, tx))?;
        Ok(rx)
    }

    /// Queue one history transaction; retention is strict (`at_ms < cutoff`).
    pub fn history(&self, rows: Vec<HistoryRow>, cutoff: i64) -> Result<Pending<()>, Error> {
        let (tx, rx) = oneshot::channel();
        self.send(Command::History(rows, cutoff, tx))?;
        Ok(rx)
    }

    fn send(&self, command: Command) -> Result<(), Error> {
        self.0.try_send(command).map_err(|e| match e {
            mpsc::TrySendError::Full(_) => Error::Full,
            mpsc::TrySendError::Disconnected(_) => Error::Closed,
        })
    }
}

/// Owns the writer lifecycle. Open/shutdown/join run before the runtime or on a blocking worker.
pub struct Writer {
    handle: WriterHandle,
    thread: JoinHandle<()>,
}

impl Writer {
    /// Spawn one writer, waiting for successful migration before returning (off-runtime).
    pub fn open(dir: &Path, capacity: usize) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::Invalid);
        }
        let dir = dir.to_owned();
        let (tx, rx) = mpsc::sync_channel(capacity);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("fenrir-store".into())
            .spawn(move || {
                let mut db = match Database::open(&dir) {
                    Ok(db) => {
                        let _ = ready_tx.send(Ok(()));
                        db
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                while let Ok(command) = rx.recv() {
                    match command {
                        Command::Replace(state, seed, reply) => {
                            let _ = reply.send(db.replace(&state, seed));
                        }
                        Command::History(rows, cutoff, reply) => {
                            let _ = reply.send(db.history_batch(&rows, cutoff));
                        }
                        Command::Shutdown => break,
                    }
                }
            })?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                handle: WriterHandle(tx),
                thread,
            }),
            result => {
                thread.join().map_err(|_| Error::WriterPanic)?;
                match result {
                    Ok(Err(e)) => Err(e),
                    _ => Err(Error::Closed),
                }
            }
        }
    }

    /// Ingress that does not own the writer thread.
    pub fn handle(&self) -> WriterHandle {
        self.handle.clone()
    }

    /// Queue a managed-state write without blocking.
    pub fn replace(&self, state: Managed, seed: bool) -> Result<Pending<bool>, Error> {
        self.handle.replace(state, seed)
    }

    /// Drain earlier commands, close SQLite, and join. Never call on the DNS runtime.
    pub fn shutdown(self) -> Result<(), Error> {
        // Blocking send is intentional: lifecycle work runs off-runtime and must not drop writes.
        let sent = self.handle.0.send(Command::Shutdown);
        self.thread.join().map_err(|_| Error::WriterPanic)?;
        sent.map_err(|_| Error::Closed)
    }
}
