# ct_rs architecture

```text
CT log lists or explicit URLs
  → HTTP readers
  → validate CT batches
  → extract and match certificate hostnames
  → JSON Lines on stdout or SQLite
```

ct_rs runs as a standalone CLI. Its HTTP traffic is outbound to CT log lists
and monitoring endpoints. Local integrations use the CLI, stdout, or SQLite.

## CLI modes

| Command | Behavior |
| --- | --- |
| `ct_rs -r rules.txt` | Follow live and emit JSON Lines on stdout. Each matching CT entry emits `log`, `index`, and `hosts`. |
| `ct_rs -r rules.txt -d matches.sqlite` | Follow live and write distinct certificate/hostname pairs and cursors to SQLite. Creates the database file when missing. |
| `ct_rs -r rules.txt -d matches.sqlite --resume` | Catch up from the next index saved for each log, then follow live. |
| `ct_rs -r rules.txt --check-host HOST` | Print `MATCH` or `MISS` offline and exit. |
| `ct_rs -r rules.txt --expect-match HOST --expect-miss HOST` | Check offline and exit nonzero if an expectation fails. Both flags can be repeated. |
| `ct_rs -r rules.txt --rule-audit -d matches.sqlite` | Rank rules individually, slowest first, using 1,000 fetched hostnames. Use the recent SQLite sample when complete, or collect a fresh live sample otherwise. Omit `-d` to sample live. |

Use `--no-ui` for plain diagnostics and `-D monitor.log` to save them.
The dashboard and diagnostics use stderr. Use `--help` for the full flag list.

The rules file has one rule per line. A bare line matches a substring,
`domain:` matches a domain and its subdomains, and `re:` uses Rust regex
syntax. A hostname is selected when any rule matches. Live monitoring reloads
valid edits and keeps the previous rules if an edit fails to compile. A
wildcard SAN such as `*.example.org` remains a literal hostname. Each SAN
is matched separately. See the [rule-writing skill](../.agents/skills/ct-rs-rules/SKILL.md).

## HTTP endpoints

With automatic discovery, ct_rs requests both of these JSON rosters:

- Chrome — `GET https://www.gstatic.com/ct/log_list/v3/log_list.json`
- Apple — `GET https://valid.apple.com/ct/log_list/current_log_list.json`

It combines entries in the usable or qualified states, merges duplicate log
IDs or URLs, and refreshes the rosters every 300 seconds by default. A failed
refresh retains the last successful roster for that source. `--log-list URL`
replaces the defaults and can be repeated. Use `--log URL` (RFC 6962) or
`--tiled-log URL` (Static CT) to select monitoring URLs directly.

Paths below are relative to each log’s monitoring URL.

| Protocol | Read the tree head | Read entries |
| --- | --- | --- |
| RFC 6962 | `GET ct/v1/get-sth` | `GET ct/v1/get-entries?start=<first>&end=<last>`, with inclusive indexes and up to 256 requested entries. |
| Static CT | `GET checkpoint` | `GET tile/data/<N>` for 256 entries or `GET tile/data/<N>.p/<W>` for the first `W` entries of a partial tile. |

For Static CT, `N` is the zero-based tile number. It is encoded in
three-digit groups, such as `003` and `x001/234`. A partial tile returning
HTTP 404 or 410 triggers a full-tile request. The cursor and observed head
still bound which entries that response can supply.

Each log has a worker that polls its head every five seconds by default.
Workers can read multiple windows in parallel during catch-up and commit
them in order. Decoded response sizes are limited to 4 MiB for rosters,
128 KiB for heads and checkpoints, and 32 MiB for entry batches. Before
matching, ct_rs validates the response format and batch structure. An
unavailable range or malformed batch leaves the cursor at the first unread
entry. HTTP 429 responses trigger pacing and backoff, with `Retry-After`
honored. Cryptographic signature and Merkle-proof verification are outside
the monitor's scope.

[RFC 6962](https://www.rfc-editor.org/rfc/rfc6962.html) · [Static CT API](https://c2sp.org/static-ct-api) · [HTTP reader](../src/logs.rs)

## SQLite schema

```sql
CREATE TABLE observations (
    cert_sha256 BLOB NOT NULL CHECK (length(cert_sha256) = 32),
    host TEXT NOT NULL,
    created INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (host, cert_sha256)
) WITHOUT ROWID, STRICT;

CREATE TABLE positions (
    log TEXT PRIMARY KEY,
    next_index INTEGER NOT NULL
);

CREATE TABLE audit_samples (
    sequence INTEGER PRIMARY KEY,
    hosts TEXT NOT NULL
);
```

- **`observations`** stores one row per distinct hostname and certificate
  digest. The digest hashes the DER of the certificate or precertificate.
  SQLite sets `created` to the UTC Unix time of the first insertion. Repeat
  sightings leave that timestamp intact. Certificate bytes are discarded.
- **`positions`** stores the next entry index for each monitoring URL.
- **`audit_samples`** stores a rolling sample of fetched names, including
  nonmatches, as JSON arrays. `sequence` records the cumulative hostname
  count at the end of each batch. The audit reads the newest 1,000 names.

SQLite uses WAL mode with `synchronous=FULL` and a monitor lock to coordinate
writers. A batch commits its observations, audit sample, and cursor in the
same transaction. When opening an older append-only database, ct_rs first
creates a backup, then merges identical pairs using their earliest `created`.

[SQLite implementation](../src/output.rs)

## Resume behavior

With a new database or an unseen log, the worker starts at the first head it
reads. On restart with `--resume`, it starts at the saved `next_index` for that
log. A log whose head temporarily trails the saved index is retried without
moving the cursor backward.

Without `--resume`, the worker starts at the greater of the current head and
the saved index, so it follows live and skips any unprocessed downtime backlog.
A batch with zero rule matches still advances the cursor after it is processed.
This keeps resume tied to entries read, including entries that produced no
output record.

[Worker implementation](../src/monitor.rs)
