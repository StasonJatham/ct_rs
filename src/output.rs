use anyhow::{Context, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Serialize, Serializer};
use std::{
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
}

impl Output {
    pub fn open(path: Option<PathBuf>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self {
                database: None,
                _lock: None,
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
             ) WITHOUT ROWID;",
        )?;
        Ok(Self {
            database: Some(database),
            _lock: Some(lock),
        })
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

    pub fn save(&mut self, log: &str, position: u64, matches: &[Match]) -> Result<()> {
        if let Some(db) = &mut self.database {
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
            tx.commit()?;
        } else if !matches.is_empty() {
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
        }
        Ok(())
    }
}
