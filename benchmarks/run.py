#!/usr/bin/env python3
"""Replay real public CT certificates through the Rust and Cert Spotter matchers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "0c644cfecc86253cd48255db76cf6abd8e989509"

# Full public tiles sampled on 2026-12-04. The preceding tile supplies rules.
SOURCES = (
    ("https://mon.sycamore.ct.letsencrypt.org/2026h2/", 4433995),
    ("https://mon.willow.ct.letsencrypt.org/2026h2/", 4223993),
    ("https://storage.googleapis.com/plumbersarms2026h2.prod.certificate.transparency.goog/", 6589790),
    ("https://storage.googleapis.com/parcelyard2026h2.prod.certificate.transparency.goog/", 6592118),
    ("https://raio2026h2a.ct.cloudflare.com/", 2877632),
)
TILE_SIZE = 256
RULES = 500


def run(*command, **kwargs):
    return subprocess.check_output(command, text=True, **kwargs).strip()


def corpus(directory):
    """Generate the synthetic fixture used only by the separate loopback test."""
    key = directory / "key.pem"
    run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
        "ec_paramgen_curve:prime256v1", "-out", key)
    paths = []
    for index in range(32):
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


def download_tile(directory, url, number, source):
    chunks = [f"{number % 1000:03d}"]
    number //= 1000
    while number:
        chunks.insert(0, f"x{number % 1000:03d}")
        number //= 1000
    tile = "/".join(chunks)
    body = subprocess.check_output(
        ["curl", "-fsS", "--compressed", "--retry", "3", "--max-time", "25",
         "-A", "ct_rs/0.1.0", f"{url}tile/data/{tile}"]
    )
    offset = 0

    def take(size):
        nonlocal offset
        end = offset + size
        if end > len(body):
            raise ValueError(f"{url} tile {tile} is truncated")
        value = body[offset:end]
        offset = end
        return value

    def vector(length_bytes):
        return take(int.from_bytes(take(length_bytes), "big"))

    certs = []
    for index in range(TILE_SIZE):
        take(8)
        entry_type = int.from_bytes(take(2), "big")
        if entry_type == 1:
            take(32)
        elif entry_type != 0:
            raise ValueError(f"{url} tile {tile} has unknown entry type {entry_type}")
        der = vector(3)
        vector(2)
        path = directory / f"{source}-{chunks[-1]}-{index:03d}.der"
        if entry_type == 1:
            path.with_suffix(".tbs").write_bytes(der)
            der = vector(3)
        vector(2)
        path.write_bytes(der)
        certs.append(path)
    if offset != len(body):
        raise ValueError(f"{url} tile {tile} has trailing data")
    return certs


def public_corpus(directory):
    def source_corpus(item):
        source, (url, end) = item
        training = download_tile(directory, url, end - 1, source)
        heldout = [cert for offset in (4, 2, 0)
                   for cert in download_tile(directory, url, end - offset, source)]
        return heldout, training

    with ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        batches = list(pool.map(source_corpus, enumerate(SOURCES)))
    return ([cert for heldout, _ in batches for cert in heldout],
            [cert for _, training in batches for cert in training])


def build(directory, upstream):
    if upstream is None:
        upstream = directory / "certspotter"
        run("git", "init", "-q", upstream)
        run("git", "fetch", "-q", "--depth", "1",
            "https://github.com/SSLMate/certspotter.git", UPSTREAM, cwd=upstream)
        run("git", "checkout", "--detach", "-q", "FETCH_HEAD", cwd=upstream)
    if run("git", "rev-parse", "HEAD", cwd=upstream) != UPSTREAM:
        raise ValueError("Cert Spotter checkout must be at the pinned revision")
    if run("git", "status", "--porcelain", "--untracked-files=no", cwd=upstream):
        raise ValueError("Cert Spotter checkout has tracked modifications")
    go = directory / "certspotter-bench"
    run("go", "build", "-o", go, ROOT / "benchmarks/certspotter.go", cwd=upstream)
    target = ROOT / "target"
    run(os.environ.get("CARGO", "cargo"), "build", "--release", "--locked", "--example",
        "benchmark", "--target-dir", target, cwd=ROOT)
    return target / "release/examples/benchmark", go


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", default=5, type=int)
    parser.add_argument("--passes", default=100, type=int)
    parser.add_argument("--upstream", type=Path, help="Reuse a checkout at the pinned revision")
    args = parser.parse_args()
    if args.rounds < 1 or args.passes < 1:
        parser.error("rounds and passes must be positive")

    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        rust, go = build(directory, args.upstream)
        heldout, training = public_corpus(directory)
        def certspotter_inputs(paths):
            return [path.with_suffix(".tbs").name if path.with_suffix(".tbs").is_file()
                    else path.name for path in paths]

        go_heldout = certspotter_inputs(heldout)
        training = certspotter_inputs(training)
        unique = len({sha256(path.read_bytes()).digest() for path in heldout})
        heldout = [path.name for path in heldout]
        domains = [
            name for name in run(go, "--domains", *training, cwd=directory).splitlines()
            if re.fullmatch(r"[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?)+", name)
            and len(name) <= 253 and all(len(label) <= 63 for label in name.split("."))
        ]
        # Stable sample across the discovered domains, without using the timed corpus.
        domains = sorted(domains, key=lambda name: sha256(name.encode()).digest())[:RULES]
        if len(domains) != RULES:
            raise ValueError(f"Only {len(domains)} eligible training domains")
        rust_rules, go_rules = directory / "rules", directory / "watchlist"
        rust_rules.write_text("".join(f"domain:{name}\n" for name in domains))
        go_rules.write_text("".join(f".{name}\n" for name in domains))
        env = {**os.environ, "GOMAXPROCS": "1"}
        commands = [("ct_rs", rust, rust_rules, heldout), ("Cert Spotter", go, go_rules, go_heldout)]
        verdicts = [run(exe, rules, "0", "check", *inputs, env=env, cwd=directory)
                    for _, exe, rules, inputs in commands]
        if any(len(flags) != len(heldout) or set(flags) - {"0", "1"} for flags in verdicts):
            raise ValueError("Invalid per-entry verification results")
        if verdicts[0] != verdicts[1]:
            mismatches = sum(a != b for a, b in zip(*verdicts))
            raise ValueError(f"Match verdicts differ on {mismatches} of {len(heldout)} entries")
        matches = verdicts[0].count("1")
        iterations = len(heldout) * args.passes
        print(f"{len(heldout):,} public entries ({unique:,} unique DER), "
              f"{sum(path.endswith('.tbs') for path in go_heldout):,} precertificates, "
              f"{RULES} rules, {matches} matching entries. {iterations:,} scans per round.", flush=True)
        results = {label: [] for label, _, _, _ in commands}
        for index in range(args.rounds):
            sequence = commands if index % 2 == 0 else reversed(commands)
            for label, exe, rules, inputs in sequence:
                rate = int(run(exe, rules, str(iterations), str(matches * args.passes),
                               *inputs, env=env, cwd=directory))
                results[label].append(rate)
                print(f"Round {index + 1}, {label}: {rate:,} entries/s", flush=True)
        rust_rate, go_rate = (statistics.median(rates) for rates in results.values())
        print(f"Median: {rust_rate:,.0f} vs {go_rate:,.0f} entries/s ({rust_rate/go_rate:.2f}×)")


if __name__ == "__main__":
    main()
