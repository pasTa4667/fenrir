//! History batches use one WAL transaction, including retention pruning.

use crate::{Database, Error};
use rusqlite::{Connection, Row, params};
use std::time::Instant;

/// Durable text-based history row, independent of temporary intern IDs.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

impl HistoryRow {
    fn read(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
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
    }
}

/// Whether a query-log status code means "blocked", also through a CNAME.
pub fn is_blocked(status: u8) -> bool {
    matches!(status, 2..=5 | 7)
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
    Ok(q.query_map([limit], HistoryRow::read)?
        .collect::<Result<_, _>>()?)
}

/// Rows between `since` and `until` that `matches` accepts, newest first, at most `limit`. Stops at
/// `deadline`; the second value says whether it got through before that. Filtering here instead of
/// in SQL keeps user input out of the statement. Never call on the DNS runtime.
pub fn search_history(
    conn: &Connection,
    since: i64,
    until: i64,
    limit: usize,
    deadline: Instant,
    matches: impl Fn(&HistoryRow) -> bool,
) -> Result<(Vec<HistoryRow>, bool), Error> {
    let mut q = conn.prepare("SELECT at_ms,client,domain,qtype,status,rcode,upstream,duration_us,protocol FROM queries WHERE at_ms BETWEEN ?1 AND ?2 ORDER BY at_ms DESC,id DESC")?;
    let mut found = Vec::new();
    for row in q.query_map([since, until], HistoryRow::read)? {
        if found.len() >= limit {
            break;
        }
        if Instant::now() >= deadline {
            return Ok((found, false));
        }
        let row = row?;
        if matches(&row) {
            found.push(row);
        }
    }
    Ok((found, true))
}
