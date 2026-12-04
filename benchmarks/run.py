#!/usr/bin/env python3
"""Compare in-memory DER parsing and domain matching with pinned Cert Spotter."""
import argparse
import os
from pathlib import Path
import statistics
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "0c644cfecc86253cd48255db76cf6abd8e989509"
CORPUS_SIZE = 32


def run(*command, **kwargs):
    return subprocess.check_output(command, text=True, **kwargs).strip()


def corpus(directory):
    key = directory / "key.pem"
    run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-out", key)
    paths = []
    for index in range(CORPUS_SIZE):
        der = directory / f"{index}.der"
        primary = "www.target.example" if index == 0 else f"www.customer{index}.example"
        run("openssl", "req", "-new", "-x509", "-key", key, "-subj", f"/CN={primary}",
            "-addext", f"subjectAltName=DNS:{primary},DNS:api.customer{index}.example,"
                       f"DNS:img.customer{index}.example",
            "-addext", "keyUsage=digitalSignature",
            "-addext", "extendedKeyUsage=serverAuth",
            "-outform", "DER", "-out", der)
        paths.append(der)
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", default=5, type=int)
    parser.add_argument("--iterations", default=160_000, type=int)
    parser.add_argument("--upstream", type=Path, help="Reuse a checkout at the pinned revision")
    args = parser.parse_args()
    if args.rounds < 1 or args.iterations < CORPUS_SIZE or args.iterations % CORPUS_SIZE:
        parser.error("rounds must be positive and iterations must be a positive multiple of 32")

    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        upstream = args.upstream or directory / "certspotter"
        if args.upstream is None:
            run("git", "init", "-q", upstream)
            run("git", "fetch", "-q", "--depth", "1",
                "https://github.com/SSLMate/certspotter.git", UPSTREAM, cwd=upstream)
            run("git", "checkout", "--detach", "-q", "FETCH_HEAD", cwd=upstream)
        if run("git", "rev-parse", "HEAD", cwd=upstream) != UPSTREAM:
            parser.error("Cert Spotter checkout must be at the pinned revision")
        tracked_changes = run("git", "status", "--porcelain", "--untracked-files=no", cwd=upstream)
        if tracked_changes:
            parser.error("Cert Spotter checkout has tracked modifications")

        target = directory / "certspotter-bench"
        run("go", "build", "-o", target, ROOT / "benchmarks/certspotter.go", cwd=upstream)
        cargo = os.environ.get("CARGO", "cargo")
        target_dir = ROOT / "target"
        run(cargo, "build", "--release", "--locked", "--example", "benchmark",
            "--target-dir", target_dir, cwd=ROOT)
        rust = target_dir / "release/examples/benchmark"
        real_corpus = corpus(directory)
        iterations = str(args.iterations)
        expected = str(args.iterations // CORPUS_SIZE)
        env = {**os.environ, "GOMAXPROCS": "1"}

        print("| Rules | ct_rs certs/s | Cert Spotter certs/s | Ratio |", flush=True)
        print("|---:|---:|---:|---:|", flush=True)
        for count in (100, 500, 1000):
            domains = [f"tenant{i}.example" for i in range(count - 1)] + ["target.example"]
            rust_rules, go_rules = directory / "rules", directory / "watchlist"
            rust_rules.write_text("".join(f"domain:{name}\n" for name in domains))
            go_rules.write_text("".join(f".{name}\n" for name in domains))
            results = {"rust": [], "go": []}
            commands = [("rust", rust, rust_rules), ("go", target, go_rules)]
            for round_index in range(args.rounds):
                sequence = commands if round_index % 2 == 0 else reversed(commands)
                for label, executable, rules in sequence:
                    rate = run(executable, rules, iterations, expected, *real_corpus, env=env)
                    results[label].append(int(rate))
            r, g = (statistics.median(results[key]) for key in ("rust", "go"))
            print(f"| {count:,} | {r:,.0f} | {g:,.0f} | {r/g:.2f}× |", flush=True)

        mixed = directory / "mixed"
        mixed.write_text(
            "".join(f"keyword{i}.invalid\n" for i in range(250))
            + "".join(f"re:^placeholder{i}\\d+\\.invalid$\n" for i in range(249))
            + "re:^www\\.target\\.example$\n"
        )
        results = [int(run(rust, mixed, iterations, expected, *real_corpus, env=env))
                   for _ in range(args.rounds)]
        print(f"Rust 500-rule mixed workload: {statistics.median(results):,.0f} certs/s.")


if __name__ == "__main__":
    main()
