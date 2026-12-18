//! Version-one schema: only fresh databases may migrate (SPEC-store).

use crate::Error;
use rusqlite::{Connection, OpenFlags};
use std::{path::Path, time::Duration};

const MANAGED: &str = "
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE groups(id INTEGER PRIMARY KEY CHECK(id BETWEEN 0 AND 62), name TEXT UNIQUE NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
INSERT INTO groups VALUES(0,'default',1);
CREATE TABLE adlists(id INTEGER PRIMARY KEY CHECK(id BETWEEN 0 AND 1023), source TEXT NOT NULL, allow INTEGER NOT NULL CHECK(allow IN (0,1)), groups INTEGER NOT NULL CHECK(groups>=0), enabled INTEGER NOT NULL CHECK(enabled IN (0,1)));
CREATE TABLE clients(network TEXT PRIMARY KEY, groups INTEGER NOT NULL CHECK(groups>=0));
CREATE TABLE domains(id INTEGER PRIMARY KEY CHECK(id>=0), kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 3), name TEXT NOT NULL, groups INTEGER NOT NULL CHECK(groups>=0));
CREATE TABLE local_records(id INTEGER PRIMARY KEY CHECK(id>=0), name TEXT NOT NULL, rrtype INTEGER NOT NULL CHECK(rrtype IN (1,5,12,28)), value TEXT NOT NULL, ttl INTEGER NOT NULL CHECK(ttl BETWEEN 0 AND 86400));
CREATE TABLE routes(id INTEGER PRIMARY KEY CHECK(id BETWEEN 1 AND 255), suffix TEXT UNIQUE NOT NULL, servers TEXT NOT NULL);
";
const HISTORY: &str = "
CREATE TABLE queries(id INTEGER PRIMARY KEY, at_ms INTEGER NOT NULL CHECK(at_ms>=0), client TEXT NOT NULL, domain TEXT NOT NULL, qtype INTEGER NOT NULL CHECK(qtype BETWEEN 0 AND 65535), status INTEGER NOT NULL CHECK(status BETWEEN 0 AND 255), rcode INTEGER NOT NULL CHECK(rcode BETWEEN 0 AND 15), upstream INTEGER CHECK(upstream BETWEEN 0 AND 254), duration_us INTEGER NOT NULL CHECK(duration_us BETWEEN 0 AND 4294967295), protocol INTEGER NOT NULL CHECK(protocol IN (0,1)));
CREATE INDEX queries_time ON queries(at_ms);
";
const SELECTS: &[&str] = &[
    "SELECT key,value FROM meta LIMIT 0",
    "SELECT id,name,enabled FROM groups LIMIT 0",
    "SELECT id,source,allow,groups,enabled FROM adlists LIMIT 0",
    "SELECT network,groups FROM clients LIMIT 0",
    "SELECT id,kind,name,groups FROM domains LIMIT 0",
    "SELECT id,name,rrtype,value,ttl FROM local_records LIMIT 0",
    "SELECT id,suffix,servers FROM routes LIMIT 0",
];

/// The two writer connections. Only construct before the runtime or on a blocking thread.
/// Production hands ownership to the dedicated store writer.
pub struct Database {
    pub(crate) managed: Connection,
    pub(crate) history: Connection,
}

impl Database {
    /// Open/migrate both files without ever replacing an existing schema.
    pub fn open(dir: &Path) -> Result<Self, Error> {
        std::fs::create_dir_all(dir)?;
        let managed = open(&dir.join("fenrir.db"), false)?;
        let history = open(&dir.join("queries.db"), true)?;
        Ok(Self { managed, history })
    }

    /// Low-level connection for schema inspection outside the runtime.
    pub fn managed(&self) -> &Connection {
        &self.managed
    }

    /// History connection for schema inspection outside the runtime.
    pub fn history(&self) -> &Connection {
        &self.history
    }

    /// Open a read-only connection; all its use must stay off the DNS runtime.
    pub fn reader(dir: &Path, history: bool) -> Result<Connection, Error> {
        let name = if history { "queries.db" } else { "fenrir.db" };
        let conn = Connection::open_with_flags(dir.join(name), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA query_only=ON; PRAGMA cache_size=-1024;")?;
        validate(&conn, history)?;
        Ok(conn)
    }
}

fn open(path: &Path, history: bool) -> Result<Connection, Error> {
    let mut conn = Connection::open(path)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > 1 {
        return Err(Error::Version(version));
    }
    if version == 0 {
        let count: u32 = conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |r| r.get(0),
        )?;
        if count != 0 {
            return Err(Error::Schema);
        }
        let tx = conn.transaction()?;
        tx.execute_batch(if history { HISTORY } else { MANAGED })?;
        tx.execute_batch("PRAGMA user_version=1")?;
        tx.commit()?;
    }
    validate(&conn, history)?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA cache_size=-1024;")?;
    Ok(conn)
}

fn validate(conn: &Connection, history: bool) -> Result<(), Error> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version > 1 {
        return Err(Error::Version(version));
    }
    if version != 1 {
        return Err(Error::Schema);
    }
    let selects = if history {
        &[
            "SELECT id,at_ms,client,domain,qtype,status,rcode,upstream,duration_us,protocol FROM queries LIMIT 0",
        ][..]
    } else {
        SELECTS
    };
    for sql in selects {
        conn.prepare(sql).map_err(|_| Error::Schema)?;
    }
    if !history {
        let default: u32 =
            conn.query_row("SELECT count(*) FROM groups WHERE id=0", [], |r| r.get(0))?;
        if default != 1 {
            return Err(Error::Schema);
        }
    }
    if conn
        .prepare("PRAGMA foreign_key_check")?
        .query([])?
        .next()?
        .is_some()
    {
        return Err(Error::Schema);
    }
    Ok(())
}
