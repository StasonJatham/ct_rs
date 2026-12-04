use crate::audit;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub struct Match {
    pub index: u64,
    pub hosts: Vec<String>,
    pub cert_sha256: Option<[u8; 32]>,
}

const OBSERVATIONS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS observations (
         cert_sha256 BLOB NOT NULL CHECK (length(cert_sha256) = 32),
         host TEXT NOT NULL,
         created INTEGER NOT NULL DEFAULT (unixepoch()),
         PRIMARY KEY (host, cert_sha256)
     ) WITHOUT ROWID, STRICT;";

fn migrate_observations(db: &mut Connection, path: &Path) -> Result<()> {
    let append_only: Option<bool> = db
        .query_row(
            "SELECT wr = 0 FROM pragma_table_list WHERE schema = 'main' AND name = 'observations'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if append_only != Some(true) {
        return Ok(());
    }

    // Hold off writers while a second connection snapshots the old data.
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let mut backup_path = path.as_os_str().to_os_string();
    backup_path.push(format!(".before-distinct-{timestamp}.sqlite"));
    let backup_path = PathBuf::from(backup_path);
    let backup = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&backup_path)
        .with_context(|| format!("create SQLite migration backup {}", backup_path.display()))?;
    backup.set_permissions(fs::metadata(path)?.permissions())?;
    Connection::open(path)?
        .execute(
            "VACUUM main INTO ?1",
            [backup_path
                .to_str()
                .context("SQLite backup path is not UTF-8")?],
        )
        .with_context(|| {
            format!(
                "back up append-only observations to {}",
                backup_path.display()
            )
        })?;
    backup.sync_all()?;

    tx.execute_batch("ALTER TABLE observations RENAME TO observations_append_only;")?;
    tx.execute_batch(OBSERVATIONS_SCHEMA)?;
    tx.execute_batch(
        "INSERT INTO observations (cert_sha256, host, created)
         SELECT cert_sha256, host, min(created)
         FROM observations_append_only
         GROUP BY host, cert_sha256;
         DROP TABLE observations_append_only;",
    )?;
    tx.commit()?;
    eprintln!(
        "Migrated SQLite observations to distinct certificate and hostname pairs. Backup: {}",
        backup_path.display()
    );
    Ok(())
}

pub struct Output {
    database: Option<Connection>,
    _lock: Option<File>,
    audit: Option<Vec<String>>,
}

impl Output {
    pub fn open(path: Option<PathBuf>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self {
                database: None,
                _lock: None,
                audit: None,
            });
        };
        let mut database = Connection::open(&path)?;
        let path = path.canonicalize()?;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".monitor-lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lock_path)?;
        lock.try_lock()
            .context("another monitor is using the database")?;
        database.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS positions (
                 log TEXT PRIMARY KEY, next_index INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_samples (
                 sequence INTEGER PRIMARY KEY, hosts TEXT NOT NULL
             );",
        )?;
        migrate_observations(&mut database, &path)?;
        database.execute_batch(OBSERVATIONS_SCHEMA)?;
        Ok(Self {
            database: Some(database),
            _lock: Some(lock),
            audit: None,
        })
    }

    pub fn audit_only() -> Self {
        Self {
            database: None,
            _lock: None,
            audit: Some(Vec::with_capacity(audit::SIZE)),
        }
    }

    pub fn audit_sample(&self) -> Option<&[String]> {
        self.audit
            .as_deref()
            .filter(|sample| sample.len() == audit::SIZE)
    }

    pub fn position(&self, log: &str) -> Result<Option<u64>> {
        match &self.database {
            Some(db) => {
                let position = db
                    .query_row(
                        "SELECT next_index FROM positions WHERE log = ?1",
                        [log],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?;
                Ok(position.map(u64::try_from).transpose()?)
            }
            None => Ok(None),
        }
    }

    pub fn save(
        &mut self,
        log: &str,
        position: u64,
        matches: &[Match],
        hosts: VecDeque<String>,
    ) -> Result<()> {
        if let Some(sample) = &mut self.audit {
            sample.extend(hosts.into_iter().take(audit::SIZE - sample.len()));
        } else if let Some(db) = &mut self.database {
            let tx = db.transaction()?;
            if !matches.is_empty() {
                let mut insert = tx.prepare_cached(
                    "INSERT INTO observations (cert_sha256, host) VALUES (?1, ?2)
                     ON CONFLICT(host, cert_sha256) DO NOTHING",
                )?;
                for entry in matches {
                    let hash = entry
                        .cert_sha256
                        .as_ref()
                        .context("missing certificate hash")?;
                    for host in &entry.hosts {
                        insert.execute(params![hash.as_slice(), host])?;
                    }
                }
            }
            tx.prepare_cached(
                "INSERT INTO positions VALUES (?1, ?2)
                 ON CONFLICT(log) DO UPDATE SET next_index = excluded.next_index",
            )?
            .execute(params![log, i64::try_from(position)?])?;
            if !hosts.is_empty() {
                tx.prepare_cached(
                    "INSERT INTO audit_samples (sequence, hosts)
                     SELECT COALESCE(MAX(sequence), 0) + ?1, ?2 FROM audit_samples",
                )?
                .execute(params![
                    i64::try_from(hosts.len())?,
                    serde_json::to_string(&hosts)?
                ])?;
                tx.prepare_cached(
                    "DELETE FROM audit_samples WHERE sequence <=
                     (SELECT MAX(sequence) FROM audit_samples) - ?1",
                )?
                .execute([audit::SIZE as i64])?;
            }
            tx.commit()?;
        } else if !matches.is_empty() {
            crate::console::with_stdout(|| -> Result<()> {
                let mut out = BufWriter::new(std::io::stdout().lock());
                #[derive(Serialize)]
                struct Record<'a> {
                    log: &'a str,
                    index: u64,
                    hosts: &'a [String],
                }
                for entry in matches {
                    serde_json::to_writer(
                        &mut out,
                        &Record {
                            log,
                            index: entry.index,
                            hosts: &entry.hosts,
                        },
                    )?;
                    out.write_all(b"\n")?;
                }
                out.flush()?;
                Ok(())
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_batch_rolls_back_observations_cursor_and_audit_sample() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("matches.sqlite");
        let mut output = Output::open(Some(db_path.clone())).unwrap();
        let log = "https://log.example/";
        let entry = |index| Match {
            index,
            hosts: vec![format!("host{index}.example")],
            cert_sha256: Some([7; 32]),
        };
        output.save(log, 5, &[entry(4)], VecDeque::new()).unwrap();
        assert!(Output::open(Some(db_path.clone())).is_err());
        let observer = Connection::open(&db_path).unwrap();
        observer
            .execute_batch(
                "CREATE TRIGGER reject_sample BEFORE INSERT ON audit_samples
             BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END;",
            )
            .unwrap();

        // The failure happens after both the observation insert and the cursor update.
        assert!(
            output
                .save(log, 6, &[entry(5)], VecDeque::from(["example".to_owned()]))
                .is_err()
        );
        assert_eq!(output.position(log).unwrap(), Some(5));
        assert_eq!(
            observer
                .query_row("SELECT group_concat(host) FROM observations", [], |row| {
                    row.get::<_, String>(0)
                })
                .unwrap(),
            "host4.example"
        );
        assert_eq!(
            observer
                .query_row("SELECT count(*) FROM audit_samples", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );

        observer
            .execute_batch("DROP TRIGGER reject_sample")
            .unwrap();
        output
            .save(log, 6, &[entry(5)], VecDeque::from(["example".to_owned()]))
            .unwrap();
        drop(output);
        let reopened = Output::open(Some(db_path)).unwrap();
        assert_eq!(reopened.position(log).unwrap(), Some(6));
        assert_eq!(
            observer
                .query_row("SELECT count(*) FROM observations", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }

    #[test]
    fn migration_keeps_earliest_sighting_and_preserves_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("matches.sqlite");
        {
            let legacy = Connection::open(&db_path).unwrap();
            legacy
                .execute_batch(
                    "CREATE TABLE observations (cert_sha256 BLOB, host TEXT, created INTEGER);
                 INSERT INTO observations VALUES (zeroblob(32), 'api.example.org', 30);
                 INSERT INTO observations VALUES (zeroblob(32), 'api.example.org', 10);",
                )
                .unwrap();
        }

        let mut output = Output::open(Some(db_path.clone())).unwrap();
        let entry = |index, hash| Match {
            index,
            hosts: vec!["*.example.org".into(), "api.example.org".into()],
            cert_sha256: Some([hash; 32]),
        };
        output
            .save("log-a", 1, &[entry(0, 0)], VecDeque::new())
            .unwrap();
        output
            .save("log-b", 2, &[entry(0, 0), entry(1, 1)], VecDeque::new())
            .unwrap();
        drop(output);

        let reopened = Output::open(Some(db_path.clone())).unwrap();
        assert_eq!(reopened.position("log-b").unwrap(), Some(2));
        let db = Connection::open(db_path).unwrap();
        let rows: Vec<(String, Vec<u8>, i64)> = db
            .prepare(
                "SELECT host, cert_sha256, created FROM observations ORDER BY cert_sha256, host",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[1], ("api.example.org".into(), vec![0; 32], 10));
        assert_eq!(rows[3].0, "api.example.org");
        assert_eq!(rows[3].1, [1; 32]);
        assert!(rows[3].2 > 10);

        let backups: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.to_string_lossy().contains(".before-distinct-"))
            .collect();
        assert_eq!(backups.len(), 1);
        let backup = Connection::open(&backups[0]).unwrap();
        assert_eq!(
            backup
                .query_row("SELECT count(*) FROM observations", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            2
        );
    }

    #[test]
    fn saved_audit_hosts_are_the_latest_thousand_in_order_across_batches() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("matches.sqlite");
        assert!(audit::saved_hosts(&path).unwrap().is_none());
        let legacy = Connection::open(&path).unwrap();
        assert!(audit::saved_hosts(&path).unwrap().is_none());
        drop(legacy);

        let mut output = Output::open(Some(path.clone())).unwrap();
        let host = |index| format!("host{index}.example");
        for (start, end, log) in [
            (0, 400, "https://a.example/"),
            (400, 900, "https://b.example/"),
            (900, 1_003, "https://a.example/"),
            (1_003, 1_209, "https://b.example/"),
            (1_209, 1_440, "https://a.example/"),
        ] {
            output
                .save(log, end, &[], (start..end).map(host).collect())
                .unwrap();
            let saved = audit::saved_hosts(&path).unwrap();
            if end < 1_000 {
                assert!(saved.is_none());
            } else {
                assert_eq!(
                    saved.unwrap(),
                    (end - 1_000..end).map(host).collect::<Vec<_>>()
                );
            }
        }
        let db = Connection::open(&path).unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM audit_samples", [], |row| row
                .get::<_, i64>(0))
                .unwrap(),
            4
        );
    }
}
