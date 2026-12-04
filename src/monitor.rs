use crate::{
    audit, console,
    output::{Match, Output},
};
use anyhow::{Result, anyhow, ensure};
use ct_rs::{
    certificate::{matching_hosts, matching_hosts_by},
    logs::{Log, PublicationGap, RateLimited, TILE_SIZE},
    retry::RetryPolicy,
    rules::Rules,
};
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct Batch {
    next: u64,
    matches: Vec<Match>,
    malformed: usize,
    rule_timing: console::RuleTiming,
    fetched_hosts: VecDeque<String>,
}

fn fetch(
    client: &Client,
    log: &Log,
    start: u64,
    end: u64,
    rules: &Rules,
    settings: Settings,
) -> Result<Batch> {
    let mut matches = Vec::new();
    let mut malformed = 0;
    let active = !settings.audit_only && !rules.is_empty();
    let measure = active && console::enabled();
    let mut fetched_hosts = VecDeque::new();
    let mut rule_timing = console::RuleTiming::default();
    let mut until_sample = 0u8;
    let next = log.batch(client, start, end, |index, der| {
        if active || settings.capture_hosts {
            let previous = fetched_hosts.len();
            let hosts = if measure || settings.capture_hosts {
                matching_hosts_by(der, |host| {
                    if settings.capture_hosts {
                        fetched_hosts.push_back(host.to_owned());
                    }
                    if !active {
                        return false;
                    }
                    if !measure {
                        return rules.matches(host);
                    }
                    if until_sample > 0 {
                        until_sample -= 1;
                        return rules.matches(host);
                    }
                    until_sample = 63;
                    let started = Instant::now();
                    let matched = rules.matches(host);
                    rule_timing.ns += started.elapsed().as_nanos() as u64;
                    rule_timing.samples += 1;
                    matched
                })
            } else {
                matching_hosts(der, rules)
            };
            if hosts.is_err() {
                fetched_hosts.truncate(previous);
            } else if settings.capture_hosts {
                audit::retain_recent(&mut fetched_hosts);
            }
            match hosts {
                Ok(hosts) if !hosts.is_empty() => matches.push(Match {
                    index,
                    hosts,
                    cert_sha256: settings.hash_matches.then(|| Sha256::digest(der).into()),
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
        rule_timing,
        fetched_hosts,
    })
}

fn fetch_window(
    client: &Client,
    log: &Log,
    mut start: u64,
    end: u64,
    rules: &Rules,
    settings: Settings,
) -> Result<Batch> {
    let mut matches = Vec::new();
    let mut malformed = 0;
    let mut rule_timing = console::RuleTiming::default();
    let mut fetched_hosts = VecDeque::new();
    while start < end {
        let batch = fetch(client, log, start, end, rules, settings)?;
        matches.extend(batch.matches);
        malformed += batch.malformed;
        rule_timing.samples += batch.rule_timing.samples;
        rule_timing.ns += batch.rule_timing.ns;
        fetched_hosts.extend(batch.fetched_hosts);
        audit::retain_recent(&mut fetched_hosts);
        start = batch.next;
    }
    Ok(Batch {
        next: end,
        matches,
        malformed,
        rule_timing,
        fetched_hosts,
    })
}

#[derive(Clone, Copy)]
pub struct Settings {
    pub hash_matches: bool,
    pub poll: Duration,
    pub retry: RetryPolicy,
    pub fetch_workers: u8,
    pub resume: bool,
    pub capture_hosts: bool,
    pub audit_only: bool,
}

#[repr(u8)]
pub enum Health {
    Connecting,
    Following,
    Retrying,
    RateLimited,
}

#[derive(Default)]
pub struct WorkerState {
    pub stopped: AtomicBool,
    health: AtomicU8,
}

impl WorkerState {
    pub fn health(&self) -> Health {
        match self.health.load(Ordering::Relaxed) {
            1 => Health::Following,
            2 => Health::Retrying,
            3 => Health::RateLimited,
            _ => Health::Connecting,
        }
    }

    fn set_health(&self, health: Health) {
        self.health.store(health as u8, Ordering::Relaxed);
    }
}

// Parking can return early (including after a blocking HTTP request unparks
// this thread). Recheck the deadline before issuing another network request.
fn wait(state: &WorkerState, duration: Duration) {
    let started = Instant::now();
    while !state.stopped.load(Ordering::Relaxed) {
        let remaining = duration.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return;
        }
        thread::park_timeout(remaining);
    }
}

pub fn run(
    client: Client,
    log: Log,
    rules: Arc<RwLock<Arc<Rules>>>,
    output: Arc<Mutex<Output>>,
    settings: Settings,
    state: Arc<WorkerState>,
) -> Result<()> {
    let Settings {
        poll,
        fetch_workers,
        resume,
        audit_only,
        retry: retry_policy,
        ..
    } = settings;
    let saved = output
        .lock()
        .map_err(|_| anyhow!("output lock poisoned"))?
        .position(&log.url)?;
    let mut position = None;
    let mut retry = retry_policy.backoff();
    let mut checkpoint_retry = retry_policy.backoff();
    let mut gap_retry = retry_policy.backoff();
    let mut pending_position = None;
    let phase = log.url.bytes().fold(0u64, |sum, byte| {
        sum.wrapping_mul(31).wrapping_add(u64::from(byte))
    });
    let poll_ms = u64::try_from(poll.as_millis()).unwrap_or(u64::MAX).max(1);
    // Stagger initial polls so starting the full roster does not hit an operator at once.
    wait(&state, Duration::from_millis(phase % poll_ms));
    while !state.stopped.load(Ordering::Relaxed) {
        let poll_started = Instant::now();
        let previous_position = position;
        let checkpoint = log.head(&client);
        let checkpoint_failed = checkpoint.is_err();
        let mut observed_head = None;
        let error = match checkpoint {
            Ok(head) => {
                checkpoint_retry.reset();
                observed_head = Some(head);
                if position.is_none() {
                    // A stale head must never rewind a stored cursor and replay committed matches.
                    let start = match saved {
                        Some(saved) if resume => saved,
                        Some(saved) => head.max(saved),
                        None => head,
                    };
                    if saved != Some(start) {
                        persist(&output, &log.url, start, &[], VecDeque::new())?;
                    }
                    position = Some(start);
                    if !console::enabled() && !audit_only {
                        console::notice(format_args!("{} following from entry {start}", log.url));
                    }
                }
                let mut start = position.unwrap_or(head);
                let result = (|| -> Result<()> {
                    ensure!(head >= start, "tree head {head} trails position {start}");
                    while start < head && !state.stopped.load(Ordering::Relaxed) {
                        if audit_only
                            && output
                                .lock()
                                .map_err(|_| anyhow!("output lock poisoned"))?
                                .audit_sample()
                                .is_some()
                        {
                            return Ok(());
                        }
                        let rules = rules
                            .read()
                            .map_err(|_| anyhow!("rules lock poisoned"))?
                            .clone();
                        // Keep static windows tile-aligned. Legacy servers can return short pages.
                        let full_windows = (head - start) / TILE_SIZE;
                        let count = full_windows.min(u64::from(fetch_workers));
                        if count > 1
                            && pending_position != Some(start)
                            && !log.paced()
                            && (!log.tiled || start.is_multiple_of(TILE_SIZE))
                        {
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
                                                settings,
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
                            let batch = fetch(&client, &log, start, head, &rules, settings)?;
                            start = commit(&output, &log.url, start, batch);
                            position = Some(start);
                        }
                    }
                    Ok(())
                })();
                match result {
                    Err(error) => error,
                    Ok(()) => {
                        state.set_health(Health::Following);
                        retry.reset();
                        gap_retry.reset();
                        log.clear_recovered_cooldown();
                        wait(&state, poll.saturating_sub(poll_started.elapsed()));
                        continue;
                    }
                }
            }
            Err(error) => error,
        };
        if previous_position.is_some() && position > previous_position {
            retry.reset();
            gap_retry.reset();
        }
        let delay = if let Some(limit) = error.downcast_ref::<RateLimited>() {
            state.set_health(Health::RateLimited);
            if limit.upstream {
                console::diagnostic(format_args!("{}: {limit}", log.url));
            }
            limit.delay
        } else if error.is::<PublicationGap>() {
            state.set_health(Health::Retrying);
            let start = position.unwrap();
            pending_position = position;
            let head = observed_head.unwrap();
            let age = if head - start <= TILE_SIZE {
                "near head"
            } else {
                "behind head"
            };
            let delay = gap_retry
                .step()
                .saturating_mul(2)
                .min(retry_policy.maximum());
            console::diagnostic(format_args!(
                "{}: publication pending ({age}, cursor {start}, head {head}): {error:#} (retry in {} ms)",
                log.url,
                delay.as_millis()
            ));
            delay
        } else {
            state.set_health(Health::Retrying);
            let forbidden = error.chain().any(|cause| {
                cause
                    .downcast_ref::<reqwest::Error>()
                    .and_then(reqwest::Error::status)
                    == Some(reqwest::StatusCode::FORBIDDEN)
            });
            // Forbidden endpoints get an occasional probe at the configured cap.
            let delay = if forbidden {
                retry_policy.maximum()
            } else if checkpoint_failed {
                checkpoint_retry.step()
            } else {
                retry.step()
            };
            let kind = if error.chain().any(|cause| {
                cause
                    .downcast_ref::<reqwest::Error>()
                    .is_some_and(reqwest::Error::is_timeout)
            }) {
                if checkpoint_failed {
                    "checkpoint timeout"
                } else {
                    "data timeout"
                }
            } else {
                "request failed"
            };
            console::diagnostic(format_args!(
                "{}: {kind}: {error:#} (retry in {} ms)",
                log.url,
                delay.as_millis()
            ));
            delay
        };
        wait(&state, delay);
    }
    Ok(())
}

fn commit(output: &Mutex<Output>, log: &str, start: u64, batch: Batch) -> u64 {
    if batch.malformed > 0 && !console::enabled() {
        console::notice(format_args!(
            "{log} skipped {} unparseable certificates in {start}..{}",
            batch.malformed, batch.next
        ));
    }
    // Output failure is fatal. Retrying a partially written stdout batch could duplicate records.
    if let Err(error) = persist(output, log, batch.next, &batch.matches, batch.fetched_hosts) {
        console::notice(format_args!(
            "output failed for {log} at {}: {error:#}",
            batch.next
        ));
        std::process::exit(1);
    }
    console::committed(
        batch.next - start,
        batch.matches.len(),
        batch.malformed,
        batch.rule_timing,
    );
    batch.next
}

fn persist(
    output: &Mutex<Output>,
    log: &str,
    position: u64,
    matches: &[Match],
    hosts: VecDeque<String>,
) -> Result<()> {
    output
        .lock()
        .map_err(|_| anyhow!("output lock poisoned"))?
        .save(log, position, matches, hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_unpark_does_not_skip_retry_deadline() {
        let state = WorkerState::default();
        let delay = Duration::from_millis(25);
        thread::current().unpark();
        let start = Instant::now();
        wait(&state, delay);
        assert!(start.elapsed() >= delay);
    }
}
