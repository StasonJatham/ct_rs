use crate::{
    logs::{Log, TILE_SIZE},
    output::{Match, Output},
};
use anyhow::{Result, anyhow, ensure};
use ct_rs::{certificate::matching_hosts, rules::Rules};
use reqwest::blocking::Client;
use std::{
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct Batch {
    next: u64,
    matches: Vec<Match>,
    malformed: usize,
}

fn fetch(
    client: &Client,
    log: &Log,
    start: u64,
    end: u64,
    rules: &Rules,
    keep_cert: bool,
) -> Result<Batch> {
    let mut matches = Vec::new();
    let mut malformed = 0;
    let active = !rules.is_empty();
    let next = log.batch(client, start, end, |index, der| {
        if active {
            match matching_hosts(der, rules) {
                Ok(hosts) if !hosts.is_empty() => matches.push(Match {
                    index,
                    hosts,
                    certificate_der: keep_cert.then(|| der.to_vec()),
                }),
                Err(_) => malformed += 1,
                _ => {}
            }
        }
    })?;
    Ok(Batch {
        next,
        matches,
        malformed,
    })
}

fn fetch_window(
    client: &Client,
    log: &Log,
    mut start: u64,
    end: u64,
    rules: &Rules,
    keep_cert: bool,
) -> Result<Batch> {
    let mut matches = Vec::new();
    let mut malformed = 0;
    while start < end {
        let batch = fetch(client, log, start, end, rules, keep_cert)?;
        matches.extend(batch.matches);
        malformed += batch.malformed;
        start = batch.next;
    }
    Ok(Batch {
        next: end,
        matches,
        malformed,
    })
}

#[derive(Clone, Copy)]
pub struct Settings {
    pub keep_cert: bool,
    pub poll: Duration,
    pub fetch_workers: u8,
    pub resume: bool,
}

pub fn run(
    client: Client,
    log: Log,
    rules: Arc<RwLock<Arc<Rules>>>,
    output: Arc<Mutex<Output>>,
    settings: Settings,
    stopped: Arc<AtomicBool>,
) -> Result<()> {
    let Settings {
        keep_cert,
        poll,
        fetch_workers,
        resume,
    } = settings;
    let saved = output
        .lock()
        .map_err(|_| anyhow!("output lock poisoned"))?
        .position(&log.url)?;
    let mut position = None;
    let mut retry = poll.max(Duration::from_secs(1));
    while !stopped.load(Ordering::Relaxed) {
        let poll_started = Instant::now();
        match log.head(&client) {
            Ok(head) => {
                if position.is_none() {
                    // A stale head must never rewind a stored cursor and replay committed matches.
                    let start = match saved {
                        Some(saved) if resume => saved,
                        Some(saved) => head.max(saved),
                        None => head,
                    };
                    if saved != Some(start) {
                        persist(&output, &log.url, start, &[])?;
                    }
                    position = Some(start);
                    eprintln!("{} following from entry {start}", log.url);
                }
                let mut start = position.unwrap_or(head);
                let result = (|| -> Result<()> {
                    ensure!(head >= start, "tree head {head} trails position {start}");
                    while start < head && !stopped.load(Ordering::Relaxed) {
                        let rules = rules
                            .read()
                            .map_err(|_| anyhow!("rules lock poisoned"))?
                            .clone();
                        // Keep static windows tile-aligned. Legacy servers can return short pages.
                        let full_windows = (head - start) / TILE_SIZE;
                        let count = full_windows.min(u64::from(fetch_workers));
                        if count > 1 && (!log.tiled || start.is_multiple_of(TILE_SIZE)) {
                            thread::scope(|scope| {
                                let handles: Vec<_> = (0..count)
                                    .map(|offset| {
                                        let tile = start + offset * TILE_SIZE;
                                        let (client, log, rules) = (&client, &log, &*rules);
                                        scope.spawn(move || {
                                            fetch_window(
                                                client,
                                                log,
                                                tile,
                                                tile + TILE_SIZE,
                                                rules,
                                                keep_cert,
                                            )
                                        })
                                    })
                                    .collect();
                                for handle in handles {
                                    let batch = handle
                                        .join()
                                        .map_err(|_| anyhow!("tile worker panicked"))??;
                                    start = commit(&output, &log.url, start, batch);
                                    position = Some(start);
                                }
                                Ok::<(), anyhow::Error>(())
                            })?;
                        } else {
                            let batch = fetch(&client, &log, start, head, &rules, keep_cert)?;
                            start = commit(&output, &log.url, start, batch);
                            position = Some(start);
                        }
                    }
                    Ok(())
                })();
                if let Err(error) = result {
                    eprintln!("{}: {error:#} (retry in {} ms)", log.url, retry.as_millis());
                } else {
                    retry = poll.max(Duration::from_secs(1));
                    thread::park_timeout(poll.saturating_sub(poll_started.elapsed()));
                    continue;
                }
            }
            Err(error) => eprintln!("{}: {error:#} (retry in {} ms)", log.url, retry.as_millis()),
        }
        thread::park_timeout(retry);
        retry = retry
            .saturating_mul(2)
            .min(Duration::from_secs(120).max(poll));
    }
    Ok(())
}

fn commit(output: &Mutex<Output>, log: &str, start: u64, batch: Batch) -> u64 {
    if batch.malformed > 0 {
        eprintln!(
            "{log} skipped {} unparseable certificates in {start}..{}",
            batch.malformed, batch.next
        );
    }
    // Output failure is fatal. Retrying a partially written stdout batch could duplicate records.
    if let Err(error) = persist(output, log, batch.next, &batch.matches) {
        eprintln!("output failed for {log} at {}: {error:#}", batch.next);
        std::process::exit(1);
    }
    batch.next
}

fn persist(output: &Mutex<Output>, log: &str, position: u64, matches: &[Match]) -> Result<()> {
    output
        .lock()
        .map_err(|_| anyhow!("output lock poisoned"))?
        .save(log, position, matches)
}
