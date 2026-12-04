use crate::process_usage;
use std::{
    env, fmt,
    fs::{File, OpenOptions},
    io::{IsTerminal, Write, stderr, stdout},
    path::Path,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Instant, SystemTime},
};
use terminal_size::{Height, Width, terminal_size_of};

static CONSOLE: OnceLock<Console> = OnceLock::new();
static DIAGNOSTICS: OnceLock<Mutex<File>> = OnceLock::new();

pub fn open_diagnostics(path: &Path) -> std::io::Result<()> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    DIAGNOSTICS.get_or_init(|| Mutex::new(file));
    Ok(())
}

pub fn diagnostic(message: fmt::Arguments<'_>) {
    if !enabled() {
        eprintln!("{message}");
    }
    write_diagnostic(message);
}

pub(crate) fn write_diagnostic(message: fmt::Arguments<'_>) {
    if let Some(file) = DIAGNOSTICS.get()
        && let Ok(mut file) = file.lock()
    {
        let now = httpdate::fmt_http_date(SystemTime::now());
        let _ = writeln!(file, "{now} {message}");
    }
}

struct Console {
    frame: Mutex<Frame>,
    color: bool,
    extended_color: bool,
    stdout_is_terminal: bool,
    storage: &'static str,
    started: Instant,
    entries: AtomicU64,
    matches: AtomicU64,
    malformed: AtomicU64,
    rule_timing: Mutex<RuleTiming>,
}

#[derive(Clone, Copy, Default)]
pub struct RuleTiming {
    pub samples: u64,
    pub ns: u64,
}

struct Frame {
    rows: usize,
    last_tick: Instant,
    last_entries: u64,
    last_cpu_seconds: Option<f64>,
    last_rule_timing: RuleTiming,
    last_rule_average: Option<f64>,
    average: f64,
    cpu: Option<f64>,
    rss: Option<f64>,
}

pub fn init(disabled: bool, sqlite: bool) {
    if disabled || !stderr().is_terminal() || env::var_os("TERM").is_some_and(|term| term == "dumb")
    {
        return;
    }
    let started = Instant::now();
    CONSOLE.get_or_init(|| Console {
        frame: Mutex::new(Frame {
            rows: 0,
            last_tick: started,
            last_entries: 0,
            last_cpu_seconds: process_usage::sample().0,
            last_rule_timing: RuleTiming::default(),
            last_rule_average: None,
            average: 0.0,
            cpu: None,
            rss: None,
        }),
        color: env::var_os("NO_COLOR").is_none(),
        extended_color: env::var("TERM")
            .is_ok_and(|term| term.contains("256color") || term.ends_with("-direct"))
            || env::var("COLORTERM")
                .is_ok_and(|term| matches!(term.as_str(), "truecolor" | "24bit")),
        stdout_is_terminal: stdout().is_terminal(),
        storage: if sqlite { "SQLITE" } else { "JSONL" },
        started,
        entries: AtomicU64::new(0),
        matches: AtomicU64::new(0),
        malformed: AtomicU64::new(0),
        rule_timing: Mutex::default(),
    });
}

pub fn enabled() -> bool {
    CONSOLE.get().is_some()
}

pub fn committed(entries: u64, matches: usize, malformed: usize, timing: RuleTiming) {
    if let Some(console) = CONSOLE.get() {
        console.entries.fetch_add(entries, Relaxed);
        console.matches.fetch_add(matches as u64, Relaxed);
        console.malformed.fetch_add(malformed as u64, Relaxed);
        if timing.samples > 0
            && let Ok(mut total) = console.rule_timing.lock()
        {
            total.samples += timing.samples;
            total.ns += timing.ns;
        }
    }
}

fn clear(frame: &mut Frame, stderr: &mut impl Write) -> std::io::Result<()> {
    for _ in 0..frame.rows {
        write!(stderr, "\x1b[1A\r\x1b[2K")?;
    }
    frame.rows = 0;
    Ok(())
}

pub fn notice(message: fmt::Arguments<'_>) {
    write_diagnostic(message);
    if let Some(console) = CONSOLE.get()
        && let Ok(mut frame) = console.frame.lock()
    {
        let mut err = stderr().lock();
        let _ = clear(&mut frame, &mut err).and_then(|_| writeln!(err, "{message}"));
    } else {
        eprintln!("{message}");
    }
}

// Suspend the panel around a batch only when stdout shares the interactive terminal.
pub fn with_stdout<T>(write_batch: impl FnOnce() -> T) -> T {
    if let Some(console) = CONSOLE.get().filter(|console| console.stdout_is_terminal)
        && let Ok(mut frame) = console.frame.lock()
    {
        let mut err = stderr().lock();
        let _ = clear(&mut frame, &mut err).and_then(|_| err.flush());
        drop(err);
        write_batch()
    } else {
        write_batch()
    }
}

pub struct Status {
    pub logs: usize,
    pub following: usize,
    pub retrying: usize,
    pub rate_limited: usize,
    pub rules: usize,
}

pub fn render(status: Status) {
    let Some(console) = CONSOLE.get() else {
        return;
    };
    let Ok(mut frame) = console.frame.lock() else {
        return;
    };
    let now = Instant::now();
    let entries = console.entries.load(Relaxed);
    let elapsed = now.duration_since(frame.last_tick);
    if elapsed.as_secs_f64() >= 1.0 {
        let (cpu_seconds, rss) = process_usage::sample();
        let cpu = cpu_seconds
            .zip(frame.last_cpu_seconds)
            .map(|(cpu, previous)| (cpu - previous).max(0.0) * 100.0 / elapsed.as_secs_f64());
        if let Ok(total) = console.rule_timing.lock()
            && total.samples > frame.last_rule_timing.samples
        {
            let samples = total.samples - frame.last_rule_timing.samples;
            let ns = total.ns - frame.last_rule_timing.ns;
            frame.last_rule_average = Some(ns as f64 / samples as f64);
            frame.last_rule_timing = *total;
        }
        let ingest = (entries - frame.last_entries) as f64 / elapsed.as_secs_f64();
        // Keep a short smoothed rate next to the last sample for bursty log publication.
        let weight = 1.0 - (-elapsed.as_secs_f64() / 10.0).exp();
        frame.average += weight * (ingest - frame.average);
        frame.cpu = cpu;
        frame.rss = rss;
        frame.last_entries = entries;
        frame.last_cpu_seconds = cpu_seconds;
        frame.last_tick = now;
    }
    let (Width(columns), Height(rows)) =
        terminal_size_of(stderr()).unwrap_or((Width(80), Height(24)));
    let width = usize::from(columns).saturating_sub(1);
    let mut err = stderr().lock();
    if clear(&mut frame, &mut err).is_err() || width == 0 {
        return;
    }

    let uptime = now.duration_since(console.started).as_secs();
    let header = format!(
        "   {:02}:{:02}:{:02}    {}",
        uptime / 3600,
        uptime / 60 % 60,
        uptime % 60,
        console.storage
    );
    let matches = console.matches.load(Relaxed);
    let malformed = console.malformed.load(Relaxed);
    let traffic = format!(
        "{:.0}/s avg    {entries} processed    {matches} matched",
        frame.average
    );
    let rule_time = frame.last_rule_average.map_or_else(
        || "match avg --".into(),
        |ns| {
            let duration = if ns >= 1e6 {
                format!("{:.3} ms", ns / 1e6)
            } else {
                format!("{:.3} us", ns / 1e3)
            };
            format!("match avg {duration}/hostname")
        },
    );
    let rules = format!("{} active    {rule_time}", status.rules);
    let mut logs = format!("{}/{} following", status.following, status.logs);
    if status.rate_limited > 0 {
        logs.push_str(&format!("    {} rate-limited", status.rate_limited));
    }
    if status.retrying > 0 {
        logs.push_str(&format!("    {} retrying", status.retrying));
    }
    // Badge colors set both foreground and background, so the theme cannot
    // pair a light accent with a light background. Body text inherits the theme.
    let (brand, warning) = if console.extended_color {
        ("\x1b[1;38;5;17;48;5;153m", "\x1b[1;38;5;52;48;5;222m")
    } else {
        ("\x1b[1;7m", "\x1b[1;7m")
    };
    let log_style = if status.retrying + status.rate_limited > 0 {
        warning
    } else {
        "\x1b[1m"
    };
    let cpu = frame
        .cpu
        .map_or("--".into(), |value| format!("{value:.1}%"));
    let rss = frame
        .rss
        .map_or("--".into(), |value| format!("{value:.1} MiB"));
    let resources = format!("{cpu}    RAM {rss}");
    let skipped = format!("{malformed} (unparseable)");
    let mut lines = vec![
        (" ct_rs ", header.as_str(), brand),
        (" Entries ", traffic.as_str(), "\x1b[1m"),
        (" Rules ", rules.as_str(), "\x1b[1m"),
        (" Logs ", logs.as_str(), log_style),
        (" CPU ", resources.as_str(), "\x1b[1m"),
    ];
    if malformed > 0 {
        lines.push((" Skipped ", skipped.as_str(), warning));
    }
    for (label, text, style) in lines.into_iter().take(usize::from(rows).saturating_sub(1)) {
        // All generated text is ASCII. Leave the last column free to avoid terminal wrapping.
        let label = &label[..label.len().min(width)];
        let text = &text[..text.len().min(width - label.len())];
        let result = if console.color {
            writeln!(err, "{style}{label}\x1b[0m{text}")
        } else {
            writeln!(err, "{label}{text}")
        };
        if result.is_err() {
            break;
        }
        frame.rows += 1;
    }
    let _ = err.flush();
}
