# ct_rs

<p align="center">
  <img src="assets/mascot.png" width="160" alt="The ct_rs crab mascot holding a Certificate Transparency certificate">
</p>

A real-time Certificate Transparency monitor in Rust. Follow public CT logs,
filter certificate hostnames with live-reloadable rules, and send matches to
JSON Lines or SQLite.

## Quickstart

With Git and Rust installed:

```sh
git clone https://github.com/StasonJatham/ct_rs.git
cd ct_rs
cargo build --release --locked
cp examples/rules.txt rules.txt
./target/release/ct_rs -r rules.txt
```

By default, ct_rs follows active logs from the Chrome and Apple lists at their
current heads. Matches stream to stdout. The terminal dashboard shows
throughput, log health, rule match time, CPU, and memory.

## Use it

| Option | What it does |
| --- | --- |
| `-d matches.sqlite` | Save distinct certificate/hostname pairs and resume cursors |
| `--resume` | Catch up from a saved SQLite cursor |
| `--no-ui` | Turn off the dashboard |
| `-D monitor.log` | Write diagnostics to a file |
| `--help` | Show all options |

SQLite stores one row per distinct `(cert_sha256, host)` pair in `observations`.
`created` is the first insertion time in UTC Unix seconds. The digest is
computed from the certificate or precertificate DER before discarding it.
Older append-only databases are backed up before merging repeated pairs.

Edit `rules.txt` while the monitor runs. Use a literal substring such as
`login`, a domain rule such as `domain:example.net`, or a Rust regex such as
`re:^edge[0-9]+\.`. Rules support internationalized hostnames and can match
literal wildcard names such as `*.example.net`.

```sh
# Test a filter offline
./target/release/ct_rs -r rules.txt --expect-match www.example.net --expect-miss otherexample.net

# Rank rules from slowest to fastest on 1,000 fetched hostnames
./target/release/ct_rs -r rules.txt --rule-audit -d matches.sqlite
```

[Starter rules](examples/rules.txt) · [Rule-writing skill for agents](.agents/skills/ct-rs-rules/SKILL.md) · [Architecture](docs/architecture.md)

## Performance

| In-memory benchmark on public CT data | Entries/s |
| --- | ---: |
| ct_rs | **634,506** |
| Cert Spotter | 73,910 |

**8.58×** in the published single-threaded Apple M4 benchmark with 500 domain
rules. Both tools found the same 484 matches across 3,840 entries. The benchmark
measures certificate parsing and hostname matching. Network I/O, output, and
cryptographic CT verification are outside the timed workload.

A separate five-minute live run processed **1.17 million entries** with 500
rules and saved **470,408 matches** to SQLite.

```sh
cargo run --release --locked --example benchmark -- --rules rules.txt
```

[Comparison harness and methodology](https://github.com/StasonJatham/ct_rs/tree/029f060292f1a59bf1af9cdcff09f61473bc0fec/benchmarks)

## Contribute

[Open an issue](https://github.com/StasonJatham/ct_rs/issues/new/choose) or
read the [contributing guide](CONTRIBUTING.md) to submit a pull request.
Licensed under [MIT](LICENSE).
