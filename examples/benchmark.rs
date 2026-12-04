use anyhow::{Context, Result, ensure};
use ct_rs::{certificate::matching_hosts, rules::Rules};
use std::{env, fs, hint::black_box, time::Instant};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    ensure!(
        args.len() >= 4,
        "usage: benchmark RULES ITERATIONS EXPECTED_HITS CERT..."
    );
    let rules = Rules::compile(&fs::read_to_string(&args[0])?)?;
    let iterations: usize = args[1].parse()?;
    let expected_hits: usize = args[2].parse()?;
    let corpus: Vec<_> = args[3..]
        .iter()
        .map(fs::read)
        .collect::<std::io::Result<_>>()?;
    let scan = |iterations| -> Result<usize> {
        let mut hits = 0;
        for der in corpus.iter().cycle().take(iterations) {
            hits += usize::from(!black_box(matching_hosts(black_box(der), &rules)?).is_empty());
        }
        Ok(hits)
    };
    scan(10_000)?;
    let start = Instant::now();
    let hits = scan(iterations).context("scan DER corpus")?;
    let elapsed = start.elapsed().as_secs_f64();
    ensure!(
        hits == expected_hits,
        "expected {expected_hits} hits, got {hits}"
    );
    println!("{:.0}", iterations as f64 / elapsed);
    Ok(())
}
