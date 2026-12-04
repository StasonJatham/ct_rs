# ct_rs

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

## Compared with Cert Spotter

For DNS name monitoring, `ct_rs` offers live rule edits, hostname-only output
by default, and faster parsing and matching on the benchmark below.

| Domain rules | ct_rs certs/s | Cert Spotter certs/s | Speedup |
| ---: | ---: | ---: | ---: |
| 100 | 657,130 | 107,917 | 6.09× |
| 500 | 676,721 | 40,982 | 16.51× |
| 1,000 | 723,763 | 28,579 | 25.32× |

Apple M4, single-threaded, median of five runs of 160,000 synthetic
certificates with a 1-in-32 hit rate. The benchmark measures in-memory
certificate parsing and domain matching. It excludes network I/O, storage,
and cryptographic auditing. Cert Spotter also verifies signed tree heads
and Merkle proofs. ct_rs is a hostname feed and omits those checks.
[Cert Spotter benchmark revision](https://github.com/SSLMate/certspotter/tree/0c644cfecc86253cd48255db76cf6abd8e989509)

```sh
python3 benchmarks/run.py
python3 benchmarks/loopback.py
```
