mod discovery;
mod logs;
mod monitor;
mod output;

use anyhow::{Context, Result};
use clap::Parser;
use ct_rs::rules::Rules;
use logs::Log;
use output::Output;
use reqwest::blocking::Client;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

#[derive(Parser)]
#[command(about = "Follow public CT logs and match DNS hostnames")]
#[command(group(clap::ArgGroup::new("explicit_logs").args(["log", "tiled_log"]).multiple(true)))]
struct Args {
    #[arg(long, default_value = "rules.txt")]
    rules: PathBuf,
    /// Write matches and resumable positions to this SQLite database.
    #[arg(long)]
    db: Option<PathBuf>,
    /// Catch up from the saved SQLite position after a restart.
    #[arg(long, requires = "db")]
    resume: bool,
    /// Include the leaf certificate or precertificate.
    #[arg(long)]
    keep_cert: bool,
    /// Seconds between tree head polls.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    poll: u64,
    /// Override the poll interval in milliseconds for explicitly selected logs.
    #[arg(long, value_parser = clap::value_parser!(u64).range(100..), requires = "explicit_logs")]
    poll_ms: Option<u64>,
    /// Concurrent requests per log during catch-up.
    #[arg(long, default_value_t = 4, visible_alias = "tile-workers", value_parser = clap::value_parser!(u8).range(1..=16))]
    fetch_workers: u8,
    /// Legacy read URL. Repeat to select multiple logs.
    #[arg(long)]
    log: Vec<String>,
    /// Static CT monitoring URL. Repeat to select multiple logs.
    #[arg(long)]
    tiled_log: Vec<String>,
    /// Replace the default Chrome and Apple log-list URLs. Repeat to combine lists.
    #[arg(long, conflicts_with = "explicit_logs")]
    log_list: Vec<String>,
    /// Interval between log-list refreshes.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
    refresh_secs: u64,
}

struct Worker {
    handle: thread::JoinHandle<Result<()>>,
    stopped: Arc<AtomicBool>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut previous = fs::read_to_string(&args.rules).context("read initial rules file")?;
    let rules = Arc::new(RwLock::new(Arc::new(Rules::compile(&previous)?)));
    let output = Arc::new(Mutex::new(Output::open(args.db)?));
    let client = Client::builder()
        .user_agent(concat!("ct_rs/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .build()?;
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
        keep_cert: args.keep_cert,
        poll: args
            .poll_ms
            .map_or(Duration::from_secs(args.poll), Duration::from_millis),
        fetch_workers: args.fetch_workers,
        resume: args.resume,
    };
    let mut workers: HashMap<String, Worker> = HashMap::new();
    let mut read_error = None;
    loop {
        if automatic {
            match updates.try_recv() {
                Ok(logs) => {
                    let desired: HashSet<_> = logs.iter().map(|log| &log.url).collect();
                    for (url, worker) in &workers {
                        if !desired.contains(url) {
                            worker.stopped.store(true, Ordering::Relaxed);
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
                let (client, log, rules, output) =
                    (client.clone(), log.clone(), rules.clone(), output.clone());
                let stopped = Arc::new(AtomicBool::new(false));
                let stop_signal = stopped.clone();
                let handle = thread::spawn(move || {
                    monitor::run(client, log, rules, output, settings, stop_signal)
                });
                Worker { handle, stopped }
            });
        }
        match fs::read_to_string(&args.rules) {
            Ok(source) => {
                read_error = None;
                if source != previous {
                    match Rules::compile(&source) {
                        Ok(updated) => {
                            *rules
                                .write()
                                .map_err(|_| anyhow::anyhow!("rules lock poisoned"))? =
                                Arc::new(updated);
                            eprintln!("reloaded {}", args.rules.display());
                        }
                        Err(error) => eprintln!("keeping previous rules: {error:#}"),
                    }
                    previous = source;
                }
            }
            Err(error) if read_error != Some(error.kind()) => {
                read_error = Some(error.kind());
                eprintln!("keeping previous rules: {error}");
            }
            Err(_) => {}
        }
        thread::sleep(Duration::from_millis(500));
    }
}
