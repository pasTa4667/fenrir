//! Managed snapshot SQL; all values are bound parameters.

use crate::{Adlist, Client, Database, Domain, Error, Group, LocalRecord, Managed, Route};
use rusqlite::{Connection, OptionalExtension, params};

impl Database {
    /// Replace all managed entities atomically, or seed once without overwriting existing state.
    /// Returns false only when a seed was already imported.
    pub fn replace(&mut self, state: &Managed, seed: bool) -> Result<bool, Error> {
        let mut bits = 0u64;
        for g in &state.groups {
            if g.id > 62 || g.name.is_empty() {
                return Err(Error::Invalid);
            }
            bits |= 1u64 << g.id;
        }
        if bits & 1 == 0
            || state.adlists.iter().any(|a| a.source.is_empty())
            || state
                .adlists
                .iter()
                .map(|x| x.groups)
                .chain(state.clients.iter().map(|x| x.groups))
                .chain(state.domains.iter().map(|x| x.groups))
                .any(|m| m & !bits != 0)
        {
            return Err(Error::Invalid);
        }
        let tx = self.managed.transaction()?;
        let seeded: Option<String> = tx
            .query_row("SELECT value FROM meta WHERE key='seeded'", [], |r| {
                r.get(0)
            })
            .optional()?;
        if seed && seeded.is_some() {
            return Ok(false);
        }
        tx.execute_batch("DELETE FROM clients; DELETE FROM domains; DELETE FROM adlists; DELETE FROM local_records; DELETE FROM routes; DELETE FROM groups;")?;
        for x in &state.groups {
            tx.execute(
                "INSERT INTO groups VALUES(?1,?2,?3)",
                params![x.id, x.name, x.enabled],
            )?;
        }
        for x in &state.adlists {
            tx.execute(
                "INSERT INTO adlists VALUES(?1,?2,?3,?4,?5)",
                params![
                    x.id,
                    x.source,
                    x.allow,
                    i64::try_from(x.groups).map_err(|_| Error::Invalid)?,
                    x.enabled
                ],
            )?;
        }
        for x in &state.clients {
            tx.execute(
                "INSERT INTO clients VALUES(?1,?2)",
                params![
                    x.network,
                    i64::try_from(x.groups).map_err(|_| Error::Invalid)?
                ],
            )?;
        }
        for x in &state.domains {
            tx.execute(
                "INSERT INTO domains VALUES(?1,?2,?3,?4)",
                params![
                    x.id,
                    x.kind,
                    x.name,
                    i64::try_from(x.groups).map_err(|_| Error::Invalid)?
                ],
            )?;
        }
        for x in &state.records {
            tx.execute(
                "INSERT INTO local_records VALUES(?1,?2,?3,?4,?5)",
                params![x.id, x.name, x.rrtype, x.value, x.ttl],
            )?;
        }
        for x in &state.routes {
            tx.execute(
                "INSERT INTO routes VALUES(?1,?2,?3)",
                params![x.id, x.suffix, x.servers],
            )?;
        }
        tx.execute("INSERT OR REPLACE INTO meta VALUES('seeded','1')", [])?;
        tx.commit()?;
        Ok(true)
    }

    /// Load a typed snapshot from the writer connection, off the runtime.
    pub fn load(&self) -> Result<Managed, Error> {
        read_managed(&self.managed)
    }
}

fn mask(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

/// Load through a read-only connection created by `Database::reader`, off the runtime.
pub fn read_managed(c: &Connection) -> Result<Managed, Error> {
    // One SQLite read transaction keeps all tables at a consistent snapshot.
    let tx = c.unchecked_transaction()?;
    let result = Managed {
        groups: tx
            .prepare("SELECT id,name,enabled FROM groups ORDER BY id")?
            .query_map([], |r| {
                Ok(Group {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    enabled: r.get(2)?,
                })
            })?
            .collect::<Result<_, _>>()?,
        adlists: tx
            .prepare("SELECT id,source,allow,groups,enabled FROM adlists ORDER BY id")?
            .query_map([], |r| {
                Ok(Adlist {
                    id: r.get(0)?,
                    source: r.get(1)?,
                    allow: r.get(2)?,
                    groups: mask(r, 3)?,
                    enabled: r.get(4)?,
                })
            })?
            .collect::<Result<_, _>>()?,
        clients: tx
            .prepare("SELECT network,groups FROM clients ORDER BY network")?
            .query_map([], |r| {
                Ok(Client {
                    network: r.get(0)?,
                    groups: mask(r, 1)?,
                })
            })?
            .collect::<Result<_, _>>()?,
        domains: tx
            .prepare("SELECT id,kind,name,groups FROM domains ORDER BY id")?
            .query_map([], |r| {
                Ok(Domain {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    name: r.get(2)?,
                    groups: mask(r, 3)?,
                })
            })?
            .collect::<Result<_, _>>()?,
        records: tx
            .prepare("SELECT id,name,rrtype,value,ttl FROM local_records ORDER BY id")?
            .query_map([], |r| {
                Ok(LocalRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    rrtype: r.get(2)?,
                    value: r.get(3)?,
                    ttl: r.get(4)?,
                })
            })?
            .collect::<Result<_, _>>()?,
        routes: tx
            .prepare("SELECT id,suffix,servers FROM routes ORDER BY id")?
            .query_map([], |r| {
                Ok(Route {
                    id: r.get(0)?,
                    suffix: r.get(1)?,
                    servers: r.get(2)?,
                })
            })?
            .collect::<Result<_, _>>()?,
    };
    tx.commit()?;
    Ok(result)
}
