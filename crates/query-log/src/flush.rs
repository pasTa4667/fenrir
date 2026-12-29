//! One acknowledged transaction per interval, plus explicit final drain.
use crate::{Error, Log, Stats};
use fenrir_store::{HistoryRow, WriterHandle};
use std::{
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

/// Runs on the collector, between events: how others read its counters and recent events.
pub type Read = Box<dyn FnOnce(&Log)>;

impl Log {
    async fn flush(
        &mut self,
        writer: &WriterHandle,
        retention: Duration,
        retry: &mut Option<Vec<HistoryRow>>,
    ) -> Result<(), Error> {
        if retry.is_none() {
            *retry = Some(self.take_pending());
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let cutoff = i64::try_from(now.saturating_sub(retention).as_millis()).unwrap_or(i64::MAX);
        // Keep one bounded owned retry copy until the writer acknowledges durability.
        let rows = retry.as_ref().cloned().unwrap_or_default();
        let result = match writer.history(rows, cutoff) {
            Ok(pending) => pending.await.map_err(|_| Error::Closed)?,
            Err(error) => Err(error),
        };
        match result {
            Ok(()) => {
                *retry = None;
                Ok(())
            }
            Err(error) => {
                self.stats.write_failures = self.stats.write_failures.saturating_add(1);
                Err(Error::Store(error))
            }
        }
    }

    /// Consume intake and answer `reads` until shutdown/close, then drain and persist or return the final error.
    /// No filesystem/SQLite call occurs here; store commands execute on its writer thread.
    pub async fn run(
        mut self,
        writer: WriterHandle,
        interval: Duration,
        retention: Duration,
        mut reads: mpsc::Receiver<Read>,
        shutdown: impl Future<Output = ()>,
    ) -> Result<Stats, Error> {
        if interval.is_zero() {
            return Err(Error::Limits);
        }
        let sink = self.intake.clone();
        let shutdown = std::pin::pin!(shutdown);
        let mut shutdown = shutdown;
        let mut deadline = tokio::time::Instant::now() + interval;
        let mut retry = None;
        loop {
            let stop = tokio::select! {
                _=&mut shutdown=>true,
                _=sink.notified()=>sink.is_closed(),
                Some(read)=reads.recv()=>{
                    self.drain();
                    read(&self);
                    false
                }
                _=tokio::time::sleep_until(deadline)=>{
                    self.drain();
                    if let Err(error)=self.flush(&writer,retention,&mut retry).await {tracing::warn!(%error,"query history flush failed; retaining bounded retry");}
                    deadline=tokio::time::Instant::now()+interval;
                    false
                }
            };
            self.drain();
            if stop {
                break;
            }
        }
        sink.close();
        self.drain();
        let had_retry = retry.is_some();
        self.flush(&writer, retention, &mut retry).await?;
        if had_retry {
            self.flush(&writer, retention, &mut retry).await?;
        }
        Ok(std::mem::take(&mut self.stats))
    }
}
