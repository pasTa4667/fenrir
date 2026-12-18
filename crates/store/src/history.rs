//! History batches use one WAL transaction, including retention pruning.

use crate::{Database, Error};
use rusqlite::{Connection, params};

/// Durable text-based history row, independent of temporary intern IDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryRow {
    /// Unix milliseconds, never used for TTL/rate decisions.
    pub at_ms: i64,
    /// Socket source address.
    pub client: String,
    /// Normalized question name.
    pub domain: String,
    /// RFC 1035 question type.
    pub qtype: u16,
    /// Stable query-log status code.
    pub status: u8,
    /// DNS header response code.
    pub rcode: u8,
    /// Selected upstream index, if any.
    pub upstream: Option<u8>,
    /// Handler elapsed time, saturating microseconds.
    pub duration_us: u32,
    /// UDP=0, TCP=1.
    pub protocol: u8,
}

impl Database {
    /// Commit the whole batch and prune older rows in one transaction.
    pub fn history_batch(&mut self, rows: &[HistoryRow], cutoff: i64) -> Result<(), Error> {
        if cutoff < 0 {
            return Err(Error::Invalid);
        }
        let tx = self.history.transaction()?;
        {
            let mut insert = tx.prepare_cached("INSERT INTO queries(at_ms,client,domain,qtype,status,rcode,upstream,duration_us,protocol) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)")?;
            for x in rows {
                insert.execute(params![
                    x.at_ms,
                    x.client,
                    x.domain,
                    x.qtype,
                    x.status,
                    x.rcode,
                    x.upstream,
                    x.duration_us,
                    x.protocol
                ])?;
            }
        }
        tx.execute("DELETE FROM queries WHERE at_ms < ?1", [cutoff])?;
        tx.commit()?;
        Ok(())
    }
}

/// Finite newest-first read on an off-runtime read-only connection (maximum 100,000 rows).
pub fn read_history(conn: &Connection, limit: u32) -> Result<Vec<HistoryRow>, Error> {
    if !(1..=100_000).contains(&limit) {
        return Err(Error::Invalid);
    }
    let mut q = conn.prepare("SELECT at_ms,client,domain,qtype,status,rcode,upstream,duration_us,protocol FROM queries ORDER BY at_ms DESC,id DESC LIMIT ?1")?;
    Ok(q.query_map([limit], |r| {
        Ok(HistoryRow {
            at_ms: r.get(0)?,
            client: r.get(1)?,
            domain: r.get(2)?,
            qtype: r.get(3)?,
            status: r.get(4)?,
            rcode: r.get(5)?,
            upstream: r.get(6)?,
            duration_us: r.get(7)?,
            protocol: r.get(8)?,
        })
    })?
    .collect::<Result<_, _>>()?)
}
