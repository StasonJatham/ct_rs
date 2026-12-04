use crate::audit;
use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, Serializer};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::PathBuf,
};

pub struct Match {
    pub index: u64,
    pub hosts: Vec<String>,
    pub certificate_der: Option<Vec<u8>>,
}

fn serialize_der<S: Serializer>(der: &Option<&[u8]>, serializer: S) -> Result<S::Ok, S::Error> {
    der.as_ref()
        .map(|bytes| STANDARD.encode(bytes))
        .serialize(serializer)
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
        let database = Connection::open(&path)?;
        let mut lock_path = path.canonicalize()?.into_os_string();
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
             CREATE TABLE IF NOT EXISTS matches (
                 log TEXT NOT NULL, entry_index INTEGER NOT NULL,
                 hosts TEXT NOT NULL, certificate_der BLOB,
                 PRIMARY KEY (log, entry_index)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS audit_samples (
                 sequence INTEGER PRIMARY KEY, hosts TEXT NOT NULL
             );",
        )?;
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
            {
                let mut insert =
                    tx.prepare_cached("INSERT INTO matches VALUES (?1, ?2, ?3, ?4)")?;
                for entry in matches {
                    insert.execute(params![
                        log,
                        i64::try_from(entry.index)?,
                        serde_json::to_string(&entry.hosts)?,
                        entry.certificate_der
                    ])?;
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
                    #[serde(
                        skip_serializing_if = "Option::is_none",
                        serialize_with = "serialize_der"
                    )]
                    certificate_der: Option<&'a [u8]>,
                }
                for entry in matches {
                    serde_json::to_writer(
                        &mut out,
                        &Record {
                            log,
                            index: entry.index,
                            hosts: &entry.hosts,
                            certificate_der: entry.certificate_der.as_deref(),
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
    fn failed_batch_rolls_back_matches_cursor_and_audit_sample() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("matches.sqlite");
        let mut output = Output::open(Some(db_path.clone())).unwrap();
        let log = "https://log.example/";
        let entry = |index| Match {
            index,
            hosts: vec![format!("host{index}.example")],
            certificate_der: None,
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

        // The failure happens after both the match insert and the cursor upsert.
        assert!(
            output
                .save(log, 6, &[entry(5)], VecDeque::from(["example".to_owned()]))
                .is_err()
        );
        assert_eq!(output.position(log).unwrap(), Some(5));
        assert_eq!(
            observer
                .query_row("SELECT group_concat(entry_index) FROM matches", [], |row| {
                    row.get::<_, String>(0)
                })
                .unwrap(),
            "4"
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
                .query_row("SELECT count(*) FROM matches", [], |row| row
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
