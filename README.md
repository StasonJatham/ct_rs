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

## How it works

The monitor combines Chrome and Apple log lists, refreshes them while running,
and reads both RFC 6962 and static CT logs directly. It fetches backlog ranges
in parallel and saves SQLite matches and cursors together.

Use one rule per line in `rules.txt`. Plain text uses Aho–Corasick,
`domain:example.com` matches a domain and its subdomains, and `re:` introduces
a Rust regex. Valid edits take effect without restarting.

Use `--log URL` or `--tiled-log URL` to select endpoints. For an explicitly
selected log, use `--poll-ms 100` where operator limits allow it.
Run `ct_rs --help` for the other options.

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

```sh
python3 benchmarks/run.py
```
