# ct_rs

<p align="center">
  <img src="assets/mascot.png" width="220" alt="The ct_rs crab mascot holding a Certificate Transparency certificate">
</p>

A real-time Certificate Transparency monitor in Rust. Follow public CT logs,
match DNS names against rules you can edit live, and stream matches as JSON
Lines or save them to SQLite.

## Build and run

```sh
cargo build --release --locked
cp rules.example.txt rules.txt
./target/release/ct_rs --rules rules.txt
```

Add `--db matches.sqlite` for persistent output or `--keep-cert` to retain
the leaf certificate. Startup follows the current head. Add `--resume` with
`--db` to catch up from a saved position after downtime.

On a terminal, stderr shows a smoothed ingestion rate, entry and match totals,
log health, and active rules. It also shows process CPU and resident RAM on
macOS and Linux. One full CPU core is 100%. Rule match time is the average for sampled hostnames and
excludes certificate parsing. The monitor paces shared endpoints and honors server cooldowns
on the affected host. Retry delays start at the poll interval and double up
to 32 times that delay by default. Override them with `--retry-base-ms` and
`--retry-max-ms`. A server's `Retry-After` can extend the wait beyond the cap.
A forbidden endpoint uses the cap for recovery probes. Missing tiles and empty
pages keep the cursor at the first unread entry and double the initial retry
delay. Checkpoints have a 5-second timeout and their own retry schedule. Data
requests keep the 60-second timeout. Providers slow down after repeated 429s
and share request slots between checkpoints and data when both are waiting.
Use `-D monitor.log` for retries, timeouts, and per-provider request counts while the
dashboard is open. Use `--no-ui` for plain diagnostics or
`NO_COLOR=1` for a colorless dashboard. Redirected stderr disables the dashboard
automatically. Match records still go to stdout as JSON Lines unless you use
SQLite.

## How it works

The monitor combines Chrome and Apple log lists, refreshes them while running,
and reads both RFC 6962 and static CT logs directly. It fetches backlog ranges
in parallel and saves SQLite matches and cursors together.

Use one rule per line in `rules.txt`. Plain text uses Aho–Corasick,
`domain:example.com` matches a domain and its subdomains, and `re:` introduces
a Rust regex. Valid edits take effect without restarting.

Use `--log URL` or `--tiled-log URL` to select endpoints. For an explicitly
selected log, use `--poll-ms 100` where operator limits allow it.
Run `ct_rs -h` or `ct_rs --help` for all short and long options.

## Audit your rules

Run `ct_rs -a -r rules.txt -d matches.sqlite` to rank individual rules by
throughput, slowest first. SQLite keeps a bounded recent sample of fetched
DNS names, including nonmatches. If fewer than 1,000 are available, the audit
collects 1,000 from new live entries, prints the ranking, and exits. You can
omit `-d` to use live data directly. The timings are per-rule measurements.
The live matcher combines rules, so their timings do not add up to its cost.

## Benchmark on public CT data

| 500 domain suffix rules | Entries/s |
| --- | ---: |
| ct_rs | **634,506** |
| Cert Spotter | **73,910** |
| Speedup | **8.58×** |

Both programs agreed on all 3,840 entries from five public CT logs, including
484 matches. The 500 rules came from separate public CT tiles. These are
single-threaded medians of five runs of 384,000 scans on an Apple M4
(Rust 1.96.0, Go 1.27.4). The benchmark times in-memory parsing and matching.
Network I/O, output, and CT audit work are outside the timed section.
[Cert Spotter revision](https://github.com/SSLMate/certspotter/tree/0c644cfecc86253cd48255db76cf6abd8e989509)

### Why it is faster

- **Less parsing and allocation.** For common v3 entries, ct_rs borrows DER
  slices and streams X.509 extensions and DNS names. Cert Spotter builds
  certificate metadata, including issuer, validity, and serial information.
- **Fewer rule comparisons.** ct_rs checks DNS-label suffixes against a hash
  set. Cert Spotter splits hostnames into labels and walks its watchlist,
  applying its wildcard matching rules.

Cert Spotter also verifies signed tree heads and Merkle proofs. ct_rs
focuses on hostname monitoring and omits those checks.

The Rust benchmark replays the same public CT tiles with your rules. You can
also pass local DER files as positional arguments. The historical comparison
harness is available at the commit that published the result.
[Original comparison harness](https://github.com/StasonJatham/ct_rs/tree/029f060292f1a59bf1af9cdcff09f61473bc0fec/benchmarks)

```sh
cargo run --release --locked --example benchmark -- --rules rules.txt
```
