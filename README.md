# ct_rs

<p align="center">
  <img src="assets/mascot.png" width="220" alt="The ct_rs crab mascot holding a Certificate Transparency certificate">
</p>

A real-time Certificate Transparency (CT) monitor in Rust. Match newly logged
hostnames against rules you can edit while it runs, then stream matches as
JSON Lines or save them to SQLite.

## Quickstart

With Git and Rust installed, clone, build, and start monitoring live CT logs.

```sh
git clone https://github.com/StasonJatham/ct_rs.git
cd ct_rs
cargo build --release --locked
cp examples/rules.txt rules.txt
./target/release/ct_rs -r rules.txt
```

Matches stream to stdout as JSON Lines. Edit `rules.txt` while the monitor is
running to change what it matches. Press Ctrl+C to stop.

To save matches locally, run with SQLite.

```sh
./target/release/ct_rs -r rules.txt -d matches.sqlite
```

By default, ct_rs follows active logs from the Chrome and Apple lists, starting
at their current heads. It reads both RFC 6962 and static CT logs directly.

| Option | What it does |
| --- | --- |
| `-d matches.sqlite` | Save matches and log cursors together in SQLite |
| `--resume` | With SQLite, catch up from saved cursors |
| `--keep-cert` | Include leaf certificates in the output |
| `--no-ui` | Disable the terminal dashboard |
| `-D monitor.log` | Log per-provider request counts, retries, and timeouts |
| `--log URL` / `--tiled-log URL` | Follow specific legacy or static log endpoints |
| `--help` | Show all options |

The dashboard runs on stderr and shows throughput, log health, sampled rule
match time, CPU, and RAM. Set `NO_COLOR=1` for a colorless dashboard.

## Matching rules

Put one rule per line in `rules.txt`. Valid edits reload automatically.
For agents, see the [rule authoring and validation skill](.agents/skills/ct-rs-rules/SKILL.md).

| Example | Matches |
| --- | --- |
| `login` | Literal substring using Aho–Corasick |
| `domain:example.net` | The domain and its subdomains |
| `re:(^\|\.)example\.org$` | A Rust regex against the hostname |

Literal rules such as `karl-fail` and `u8293rhufbn` match substrings.
Unicode literals such as `örsa.de` also match Punycode hostnames from CT.
Use `domain:örsa.de` when you want DNS label boundaries. Regexes can match
the Punycode or decoded Unicode form, including any leading wildcard.

`domain:` accepts DNS hostname labels up to 63 ASCII characters after IDNA
conversion, with up to 253 characters in the full name excluding the optional
trailing dot. Labels allow letters, digits, and interior hyphens. Literal
rules are substring filters. Invalid domain and regex rules report their
line number before monitoring starts. IP addresses, address-and-port pairs,
and CIDR ranges are skipped with a line-numbered warning, including in the
benchmark.

Test a filter offline with the same matcher used during monitoring.

```sh
./target/release/ct_rs -r examples/rules.txt \
  --expect-match www.example.net --expect-miss otherexample.net
```

Repeat either flag to check more hostnames. A failed expectation exits with
an error. Use `--check-host HOST` to print the result without an expectation.

Use `-a -r rules.txt -d matches.sqlite` to rank individual rules by throughput,
slowest first. The audit uses 1,000 recent hostnames from SQLite when available
and collects a fresh live sample otherwise. Omit `-d` to sample live directly.

## Input validation

ct_rs validates typed JSON responses and CT binary framing before handing a
batch to the matcher. It limits decoded bodies to 128 KiB for tree heads and
checkpoints, 4 MiB for log lists, and 32 MiB for entry batches. A malformed
batch leaves its cursor pending. Invalid DNS names are excluded from matching
and output.

Wildcard names retain a single leading `*.`. For example,
`domain:example.org` matches `example.org`, `www.example.org`, and
`*.example.org`. Regexes see the literal asterisk, so `re:^\*\.` matches
wildcard names. The monitor reports the certificate name as written after
normalization. A wildcard SAN does not enumerate subdomains.

Structural validation checks the response format and certificate names.
Cryptographic verification of signatures and Merkle proofs is outside the
scope of ct_rs.

## Handling log failures

ct_rs slows requests after HTTP 429s and honors `Retry-After`. Retry delays
double up to a local cap. Use `--retry-base-ms` and `--retry-max-ms` to tune
the retry base and cap. By default, the base is the poll interval and the cap
is 32× the base. Missing tiles
and empty pages leave the cursor at the first unread entry. Checkpoint
requests get 5 seconds and data requests get 60 seconds.

## Benchmark

**8.58× the in-memory parsing and matching throughput of Cert Spotter** on an
Apple M4 with 500 domain suffix rules.

| Tool | Entries/s |
| --- | ---: |
| ct_rs | **634,506** |
| Cert Spotter | 73,910 |

Both tools agreed on 484 matches across 3,840 entries from five public CT
logs. Results are single-threaded medians of five runs of 384,000 scans
(Rust 1.96.0, Go 1.27.4). The timed workload excludes network I/O, output, and
CT verification. Cert Spotter verifies signed tree heads and Merkle proofs.
ct_rs focuses on hostname monitoring and omits those checks.

ct_rs borrows DER slices, extracts DNS names without building full certificate
metadata, and checks domain suffixes with a hash set.

```sh
cargo run --release --locked --example benchmark -- --rules rules.txt
```

[Original comparison harness](https://github.com/StasonJatham/ct_rs/tree/029f060292f1a59bf1af9cdcff09f61473bc0fec/benchmarks) · [Cert Spotter revision](https://github.com/SSLMate/certspotter/tree/0c644cfecc86253cd48255db76cf6abd8e989509)

## Contributing

See the [contributing guide](CONTRIBUTING.md) for issue reports, pull requests,
and local checks. The project is licensed under the [MIT License](LICENSE).
