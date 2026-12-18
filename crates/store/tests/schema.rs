use fenrir_store::{Database, Error};
use rusqlite::Connection;
use std::{fs, path::PathBuf};

fn dir(tag: &str) -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("fenrir-store-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn fresh_reopen_readonly_and_constraints() {
    let dir = dir("schema").unwrap();
    for _ in 0..2 {
        let db = Database::open(&dir).unwrap();
        assert_eq!(
            db.managed()
                .query_row("SELECT name FROM groups WHERE id=0", [], |r| r
                    .get::<_, String>(0))
                .unwrap(),
            "default"
        );
        assert_eq!(
            db.managed()
                .query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "wal"
        );
        assert!(
            db.managed()
                .execute("INSERT INTO groups VALUES (63,'bad',1)", [])
                .is_err()
        );
    }
    let reader = Database::reader(&dir, false).unwrap();
    assert!(reader.execute("DELETE FROM groups", []).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn refuses_future_unversioned_and_incomplete_schema() {
    for (tag, sql, newer) in [
        ("future", "PRAGMA user_version=2;", true),
        ("unversioned", "CREATE TABLE mine(a);", false),
        ("incomplete", "PRAGMA user_version=1;", false),
    ] {
        let dir = dir(tag).unwrap();
        Connection::open(dir.join("fenrir.db"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        let err = Database::open(&dir).err().unwrap();
        assert!(
            if newer {
                matches!(err, Error::Version(2))
            } else {
                matches!(err, Error::Schema)
            },
            "{err:?}"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn corrupt_database_and_io_errors_are_reported() {
    let dir = dir("corrupt").unwrap();
    fs::write(dir.join("fenrir.db"), b"not sqlite").unwrap();
    assert!(matches!(Database::open(&dir), Err(Error::Sql(_))));
    assert!(matches!(
        Database::open(&dir.join("fenrir.db")),
        Err(Error::Io(_))
    ));
    fs::remove_dir_all(dir).unwrap();
}
