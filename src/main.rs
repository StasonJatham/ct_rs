mod audit;
mod console;
mod discovery;
mod monitor;
mod output;
mod process_usage;

use anyhow::{Context, Result};
use clap::Parser;
use ct_rs::{
    logs::Log,
    retry::RetryPolicy,
    rules::{Rules, skipped_ip_rules},
};
use output::Output;
use reqwest::blocking::Client;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock, atomic::Ordering, mpsc},
    thread,
    time::{Duration, Instant},
};

#[derive(Parser)]
#[command(
    version,
    about = "Real-time Certificate Transparency hostname monitor",
    long_about = "Follow public Certificate Transparency logs and match DNS names with live-reloadable rules. By default, ct_rs follows the active Chrome and Apple log rosters.",
    after_help = "Examples:\n  ct_rs -r rules.txt                  Follow live and emit JSON Lines\n  ct_rs -r rules.txt -d matches.db    Save matches to SQLite\n  ct_rs -r rules.txt -q               Run with plain diagnostics\n\nThe dashboard uses stderr. Set NO_COLOR=1 to keep the dashboard without colors."
)]
#[command(group(clap::ArgGroup::new("explicit_logs").args(["log", "tiled_log"]).multiple(true)))]
struct Args {
    #[arg(
        long,
        short = 'r',
        help_heading = "Rules and output",
        default_value = "rules.txt"
    )]
    rules: PathBuf,
    #[arg(
        help = "Append hostname observations and save resume cursors to SQLite",
        long,
        short = 'd',
        help_heading = "Rules and output"
    )]
    db: Option<PathBuf>,
    #[arg(
        help = "Catch up from the saved SQLite position after a restart",
        long,
        short = 'R',
        help_heading = "Rules and output",
        requires = "db"
    )]
    resume: bool,
    #[arg(help = "Seconds between tree head polls", long, short = 'p', help_heading = "Polling and catch-up", default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    poll: u64,
    #[arg(help = "Override the poll interval in milliseconds for explicitly selected logs", long, short = 'm', help_heading = "Polling and catch-up", value_parser = clap::value_parser!(u64).range(100..), requires = "explicit_logs")]
    poll_ms: Option<u64>,
    #[arg(help = "First retry delay in milliseconds. Defaults to the poll interval", long, short = 'b', help_heading = "Polling and catch-up", value_parser = clap::value_parser!(u64).range(1..))]
    retry_base_ms: Option<u64>,
    #[arg(help = "Maximum local retry delay in milliseconds. Defaults to 32 times the first delay", long, short = 'B', help_heading = "Polling and catch-up", value_parser = clap::value_parser!(u64).range(1..))]
    retry_max_ms: Option<u64>,
    #[arg(help = "Concurrent requests per log during catch-up", long, short = 'w', help_heading = "Polling and catch-up", default_value_t = 4, visible_alias = "tile-workers", value_parser = clap::value_parser!(u8).range(1..=16))]
    fetch_workers: u8,
    #[arg(
        help = "Legacy read URL. Repeat to select multiple logs",
        long,
        short = 'l',
        help_heading = "Log sources"
    )]
    log: Vec<String>,
    #[arg(
        help = "Static CT monitoring URL. Repeat to select multiple logs",
        long,
        short = 't',
        help_heading = "Log sources"
    )]
    tiled_log: Vec<String>,
    #[arg(
        help = "Replace the default Chrome and Apple log-list URLs. Repeat to combine lists",
        long,
        short = 'L',
        help_heading = "Log sources",
        conflicts_with = "explicit_logs"
    )]
    log_list: Vec<String>,
    #[arg(help = "Interval between log-list refreshes", long, short = 's', help_heading = "Log sources", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
    refresh_secs: u64,
    #[arg(
        help = "Disable the interactive status panel. Diagnostics still go to stderr",
        long,
        short = 'q',
        help_heading = "Display"
    )]
    no_ui: bool,
    #[arg(
        help = "Append monitor diagnostics to a file, including when the dashboard is enabled",
        long,
        short = 'D',
        help_heading = "Display"
    )]
    diagnostics: Option<PathBuf>,
    #[arg(
        help = "Rank individual rules using 1,000 recently fetched hostnames, then exit",
        long,
        short = 'a',
        help_heading = "Rules and output",
        conflicts_with = "resume"
    )]
    rule_audit: bool,
    #[arg(help = "Print MATCH or MISS for a hostname and exit. Repeat for multiple hostnames", long, value_name = "HOST", help_heading = "Offline rule checks", conflicts_with_all = ["rule_audit", "db"])]
    check_host: Vec<String>,
    #[arg(help = "Fail if this hostname does not match. Repeat for multiple hostnames", long, value_name = "HOST", help_heading = "Offline rule checks", conflicts_with_all = ["rule_audit", "db"])]
    expect_match: Vec<String>,
    #[arg(help = "Fail if this hostname matches. Repeat for multiple hostnames", long, value_name = "HOST", help_heading = "Offline rule checks", conflicts_with_all = ["rule_audit", "db"])]
    expect_miss: Vec<String>,
}

struct Worker {
    handle: thread::JoinHandle<Result<()>>,
    state: Arc<monitor::WorkerState>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let poll = args
        .poll_ms
        .map_or(Duration::from_secs(args.poll), Duration::from_millis);
    let initial = args.retry_base_ms.map_or(poll, Duration::from_millis);
    let maximum = args
        .retry_max_ms
        .map_or_else(|| initial.saturating_mul(32), Duration::from_millis);
    let retry = RetryPolicy::new(initial, maximum)?;
    let mut previous = fs::read_to_string(&args.rules).context("read initial rules file")?;
    let compiled = Rules::compile(&previous)
        .with_context(|| format!("invalid rules file {}", args.rules.display()))?;
    for (line, rule) in skipped_ip_rules(&previous) {
        eprintln!(
            "{}:{line}: skipped unsupported IP rule {rule:?}",
            args.rules.display()
        );
    }
    let checks = [
        (&args.check_host, None),
        (&args.expect_match, Some(true)),
        (&args.expect_miss, Some(false)),
    ];
    if checks.iter().any(|(hosts, _)| !hosts.is_empty()) {
        let mut failures = 0;
        for (hosts, expected) in checks {
            for host in hosts {
                let matched = compiled
                    .check_hostname(host)
                    .with_context(|| format!("invalid hostname {host:?}"))?;
                let outcome = if matched { "MATCH" } else { "MISS" };
                if let Some(expected) = expected.filter(|expected| *expected != matched) {
                    let wanted = if expected { "MATCH" } else { "MISS" };
                    eprintln!("{outcome} {host} (expected {wanted})");
                    failures += 1;
                } else {
                    println!("{outcome} {host}");
                }
            }
        }
        anyhow::ensure!(failures == 0, "{failures} hostname checks failed");
        return Ok(());
    }
    let sqlite = args.db.is_some();
    if args.rule_audit {
        anyhow::ensure!(!compiled.is_empty(), "rule audit needs at least one rule");
        if let Some(path) = &args.db
            && let Some(hosts) = audit::saved_hosts(path)?
        {
            return audit::report(&previous, &hosts, "SQLite");
        }
        eprintln!("Collecting 1,000 hostnames from new CT entries...");
    }
    let rules = Arc::new(RwLock::new(Arc::new(compiled)));
    let output = if args.rule_audit {
        Output::audit_only()
    } else {
        Output::open(args.db)?
    };
    let output = Arc::new(Mutex::new(output));
    let mut next_provider_report = args.diagnostics.as_ref().map(|_| Instant::now());
    if let Some(path) = &args.diagnostics {
        console::open_diagnostics(path)
            .with_context(|| format!("open diagnostics {}", path.display()))?;
    }
    let client = Client::builder()
        .user_agent(concat!("ct_rs/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()?;
    console::init(args.no_ui || args.rule_audit, sqlite);
    let explicit: Vec<_> = args
        .log
        .iter()
        .map(|url| Log::new(url, false))
        .chain(args.tiled_log.iter().map(|url| Log::new(url, true)))
        .collect();
    let (send, updates) = mpsc::sync_channel(1);
    let mut selected = explicit;
    let automatic = selected.is_empty();
    if automatic {
        let sources = if args.log_list.is_empty() {
            discovery::SOURCES
                .iter()
                .map(|url| (*url).to_owned())
                .collect()
        } else {
            args.log_list
        };
        let client = client.clone();
        let interval = Duration::from_secs(args.refresh_secs);
        thread::spawn(move || discovery::refresh(client, sources, interval, send));
    }
    let settings = monitor::Settings {
        hash_matches: sqlite && !args.rule_audit,
        poll,
        retry,
        fetch_workers: args.fetch_workers,
        resume: args.resume,
        capture_hosts: sqlite || args.rule_audit,
        audit_only: args.rule_audit,
    };
    let mut workers: HashMap<String, Worker> = HashMap::new();
    let mut read_error = None;
    loop {
        if args.rule_audit {
            let sample = output
                .lock()
                .map_err(|_| anyhow::anyhow!("output lock poisoned"))?
                .audit_sample()
                .map(<[String]>::to_vec);
            if let Some(sample) = sample {
                for worker in workers.values() {
                    worker.state.stopped.store(true, Ordering::Relaxed);
                    worker.handle.thread().unpark();
                }
                return audit::report(&previous, &sample, "live CT logs");
            }
        }
        if automatic {
            match updates.try_recv() {
                Ok(logs) => {
                    let desired: HashSet<_> = logs.iter().map(|log| &log.url).collect();
                    for (url, worker) in &workers {
                        if !desired.contains(url) {
                            worker.state.stopped.store(true, Ordering::Relaxed);
                            worker.handle.thread().unpark();
                        }
                    }
                    selected = logs;
                }
                Err(mpsc::TryRecvError::Disconnected) => anyhow::bail!("CT log discovery stopped"),
                Err(mpsc::TryRecvError::Empty) => (),
            }
        }
        let finished: Vec<_> = workers
            .iter()
            .filter(|(_, worker)| worker.handle.is_finished())
            .map(|(url, _)| url.clone())
            .collect();
        for url in finished {
            if let Some(worker) = workers.remove(&url) {
                worker
                    .handle
                    .join()
                    .map_err(|_| anyhow::anyhow!("CT log worker panicked: {url}"))??;
            }
        }
        for log in &selected {
            workers.entry(log.url.clone()).or_insert_with(|| {
                let (client, log, rules, output) = (
                    client.clone(),
                    log.clone()
                        .with_retry_policy(retry)
                        .with_checkpoint_timeout(Duration::from_secs(5)),
                    rules.clone(),
                    output.clone(),
                );
                let state = Arc::new(monitor::WorkerState::default());
                let worker_state = state.clone();
                let handle = thread::spawn(move || {
                    monitor::run(client, log, rules, output, settings, worker_state)
                });
                Worker { handle, state }
            });
        }
        if !args.rule_audit {
            match fs::read_to_string(&args.rules) {
                Ok(source) => {
                    read_error = None;
                    if source != previous {
                        match Rules::compile(&source) {
                            Ok(updated) => {
                                for (line, rule) in skipped_ip_rules(&source) {
                                    console::notice(format_args!(
                                        "{}:{line}: skipped unsupported IP rule {rule:?}",
                                        args.rules.display()
                                    ));
                                }
                                *rules
                                    .write()
                                    .map_err(|_| anyhow::anyhow!("rules lock poisoned"))? =
                                    Arc::new(updated);
                                console::notice(format_args!("reloaded {}", args.rules.display()));
                            }
                            Err(error) => {
                                console::notice(format_args!("keeping previous rules: {error:#}"))
                            }
                        }
                        previous = source;
                    }
                }
                Err(error) if read_error != Some(error.kind()) => {
                    read_error = Some(error.kind());
                    console::notice(format_args!("keeping previous rules: {error}"));
                }
                Err(_) => {}
            }
        }
        if next_provider_report.is_some_and(|next| Instant::now() >= next) && !selected.is_empty() {
            let mut reported = HashSet::new();
            for log in &selected {
                if let Some((provider, [data, checkpoints], [data_429, checkpoint_429], gap)) =
                    log.provider_stats()
                    && reported.insert(provider)
                {
                    console::write_diagnostic(format_args!(
                        "provider {provider} requests data={data} checkpoint={checkpoints} 429 data={data_429} checkpoint={checkpoint_429} gap_ms={}",
                        gap.as_millis()
                    ));
                }
            }
            next_provider_report = Some(Instant::now() + Duration::from_secs(5));
        }
        if console::enabled() {
            let mut status = console::Status {
                logs: 0,
                following: 0,
                retrying: 0,
                rate_limited: 0,
                rules: rules
                    .read()
                    .map_err(|_| anyhow::anyhow!("rules lock poisoned"))?
                    .len(),
            };
            for worker in workers
                .values()
                .filter(|worker| !worker.state.stopped.load(Ordering::Relaxed))
            {
                status.logs += 1;
                match worker.state.health() {
                    monitor::Health::Following => status.following += 1,
                    monitor::Health::Retrying => status.retrying += 1,
                    monitor::Health::RateLimited => status.rate_limited += 1,
                    monitor::Health::Connecting => {}
                }
            }
            console::render(status);
        }
        thread::sleep(Duration::from_millis(500));
    }
}
