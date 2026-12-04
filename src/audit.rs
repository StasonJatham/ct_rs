use anyhow::{Context, Result, ensure};
use ct_rs::rules::{Rules, rule_lines};
use rusqlite::{Connection, OpenFlags};
use std::{collections::VecDeque, hint::black_box, path::Path, time::Instant};

pub const SIZE: usize = 1_000;

pub fn saved_hosts(path: &Path) -> Result<Option<Vec<String>>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("open {}", path.display()))?;
    let has_samples: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'audit_samples' AND type = 'table')",
        [],
        |row| row.get(0),
    )?;
    if !has_samples {
        return Ok(None);
    }
    let mut statement = db.prepare("SELECT hosts FROM audit_samples ORDER BY sequence DESC")?;
    let mut rows = statement.query([])?;
    let mut hosts = Vec::with_capacity(SIZE);
    while hosts.len() < SIZE {
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let row: String = row.get(0)?;
        let batch: Vec<String> = serde_json::from_str(&row).context("decode saved host sample")?;
        hosts.extend(batch.into_iter().rev().take(SIZE - hosts.len()));
    }
    hosts.reverse();
    Ok(Some(hosts))
}

pub fn retain_recent(hosts: &mut VecDeque<String>) {
    hosts.drain(..hosts.len().saturating_sub(SIZE));
}

pub fn report(source: &str, hosts: &[String], sample_source: &str) -> Result<()> {
    ensure!(hosts.len() == SIZE, "rule audit needs {SIZE} hostnames");
    const PASSES: usize = 5;
    let mut rows = Vec::new();
    for (line, rule) in rule_lines(source) {
        let matcher =
            Rules::compile(rule).with_context(|| format!("compile rule on line {line}"))?;
        let scan = || {
            hosts
                .iter()
                .filter(|host| black_box(matcher.matches(black_box(host))))
                .count()
        };
        let hits = scan();
        let start = Instant::now();
        for _ in 0..PASSES {
            black_box(scan());
        }
        let seconds = start.elapsed().as_secs_f64().max(1e-9);
        rows.push((seconds / (SIZE * PASSES) as f64, hits, line, rule));
    }
    ensure!(!rows.is_empty(), "rule audit needs at least one rule");
    rows.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.2.cmp(&b.2)));
    println!("Rule audit · {SIZE} hostnames from {sample_source} · slowest first");
    println!("Isolated per-rule measurements. Live rules share automata.");
    println!(
        "{:>5} {:>12} {:>12} {:>5}  RULE",
        "LINE", "HOSTS/S", "US/HOST", "HITS"
    );
    for (seconds, hits, line, rule) in rows {
        println!(
            "{line:>5} {:>12.0} {:>12.3} {hits:>5}  {rule}",
            1.0 / seconds,
            seconds * 1e6
        );
    }
    Ok(())
}
