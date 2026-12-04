use anyhow::{Context, Result, ensure};
use clap::Parser;
use ct_rs::{
    certificate::matching_hosts,
    logs::{Log, TILE_SIZE},
    rules::{Rules, skipped_ip_rules},
};
use reqwest::blocking::Client;
use std::{
    fs,
    hint::black_box,
    num::NonZeroUsize,
    path::PathBuf,
    time::{Duration, Instant},
};

// The same held-out tiles used in the published comparison.
const PUBLIC_TILES: [(&str, u64); 5] = [
    ("https://mon.sycamore.ct.letsencrypt.org/2026h2/", 4_433_995),
    ("https://mon.willow.ct.letsencrypt.org/2026h2/", 4_223_993),
    (
        "https://storage.googleapis.com/plumbersarms2026h2.prod.certificate.transparency.goog/",
        6_589_790,
    ),
    (
        "https://storage.googleapis.com/parcelyard2026h2.prod.certificate.transparency.goog/",
        6_592_118,
    ),
    ("https://raio2026h2a.ct.cloudflare.com/", 2_877_632),
];

#[derive(Parser)]
#[command(about = "Benchmark in-memory CT certificate parsing and hostname matching")]
struct Args {
    #[arg(long, default_value = "rules.example.txt")]
    rules: PathBuf,
    /// Number of timed passes over the corpus.
    #[arg(long, default_value = "100")]
    passes: NonZeroUsize,
    /// Local DER certificates. With none, download the pinned public CT tiles.
    certificates: Vec<PathBuf>,
}

fn public_corpus() -> Result<Vec<Vec<u8>>> {
    let client = Client::builder()
        .user_agent(concat!("ct_rs/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut corpus = Vec::new();
    for (url, tile) in PUBLIC_TILES {
        let log = Log::new(url, true);
        for offset in [4, 2, 0] {
            let start = (tile - offset) * TILE_SIZE;
            log.batch(&client, start, start + TILE_SIZE, |_, der| {
                corpus.push(der.to_vec());
            })
            .with_context(|| format!("read public tile {} from {url}", tile - offset))?;
        }
    }
    Ok(corpus)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let source = fs::read_to_string(&args.rules)
        .with_context(|| format!("read {}", args.rules.display()))?;
    let rules = Rules::compile(&source)
        .with_context(|| format!("invalid rules file {}", args.rules.display()))?;
    let mut skipped = 0;
    for (line, rule) in skipped_ip_rules(&source) {
        eprintln!(
            "{}:{line}: skipped unsupported IP rule {rule:?}",
            args.rules.display()
        );
        skipped += 1;
    }
    let corpus = if args.certificates.is_empty() {
        public_corpus()?
    } else {
        args.certificates
            .iter()
            .map(|path| fs::read(path).with_context(|| format!("read {}", path.display())))
            .collect::<Result<_>>()?
    };
    let entries = corpus
        .len()
        .checked_mul(args.passes.get())
        .context("too many passes")?;
    let scan = |entries| -> Result<usize> {
        let mut hits = 0;
        for der in corpus.iter().cycle().take(entries) {
            hits += usize::from(!black_box(matching_hosts(black_box(der), &rules)?).is_empty());
        }
        Ok(hits)
    };
    let matches_per_pass = scan(corpus.len())?;
    scan(10_000)?;
    let start = Instant::now();
    let matches = scan(entries)?;
    let seconds = start.elapsed().as_secs_f64();
    ensure!(
        matches == matches_per_pass * args.passes.get(),
        "match count changed during replay"
    );
    println!(
        "{:.0} entries/s | {} rules | {} certificates | {} matches per pass | {} passes | {skipped} IP rules skipped",
        entries as f64 / seconds,
        rules.len(),
        corpus.len(),
        matches_per_pass,
        args.passes
    );
    Ok(())
}
