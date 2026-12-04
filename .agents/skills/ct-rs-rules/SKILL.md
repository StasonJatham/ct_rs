---
name: ct-rs-rules
description: Build and refine ct_rs hostname filters from intended matches, exclusions, and examples. Use when an agent needs to turn a hostname matching request into ready-to-use rules, then validate the filter and benchmark it when needed.
---

# Build ct_rs hostname filters

Turn the user's matching intent into copy-ready `rules.txt` lines. Work from
the ct_rs repository root and use [examples/rules.txt](../../../examples/rules.txt)
for syntax examples. Keep candidate rules separate until their checks pass.

1. Identify what the filter should catch and which look-alikes it should leave
   out. Decide whether the match applies to a substring, a complete label, or a
   domain suffix. Use the user's examples to infer intent and state any scope
   assumption that changes the result.
2. Build the smallest rule set that covers that intent. Prefer the literal or
   domain form whenever it expresses the requirement. Use regex for structure
   such as label boundaries, alternatives, numeric suffixes, or wildcard policy.
   When refining an existing filter, check whether another rule already matches
   any proposed exclusion.
3. Check expected matches and near misses, then deliver the exact rule lines.
   Explain any remaining boundary or limitation that matters to the user.
   Benchmark when throughput is part of the task or a measured hotspot warrants it.

## Choose a rule type

Use one rule per line. Blank lines and lines beginning with `#` are ignored. Put comments on separate lines. Any matching rule selects the hostname. Rule order gives no precedence, and there is no deny rule.

| Intent | Example | Behavior |
| --- | --- | --- |
| Find text anywhere | `karl-fail` | ASCII case-insensitive substring |
| Include a domain and its subdomains | `domain:example.org` | DNS label boundaries, including wildcard names under the domain |
| Match structure | `re:^edge[0-9]+\.example\.org$` | Rust regex search. Use anchors or boundaries where needed |

Use `domain:` for a DNS suffix and a bare literal for a substring. Use regex when the condition needs structure. These are valid file lines:

```text
u8293rhufbn
domain:例子.中国
domain:пример.рф
örsa.de
re:^edge[0-9]+\.example\.org$
re:(^|\.)(admin|sso|vpn)(\.|$)
re:^\*\.üäö\.de$
```

- Write Rust regex syntax without slash delimiters. Use `\.` for a literal dot. Lookaround and backreferences are unsupported. For a complete hostname, anchor both ends. For a complete label, use dot or string boundaries.
- ct_rs lowercases ASCII certificate names and strips a trailing dot before matching.
- `domain:` converts Unicode and Punycode to the same IDNA form. Unicode literals can match decoded Punycode hostnames. Regexes run on the Punycode form and can also match the decoded Unicode form. A Unicode regex is case-sensitive unless it specifies a flag such as `(?i)`.
- Each `domain:` label must be 1–63 ASCII characters after IDNA conversion. The full name can be up to 253 characters excluding an optional root dot. Labels allow letters, digits, and interior hyphens. Put wildcard logic in a regex. Hostname rules take names without schemes, paths, or ports.
- IP addresses, socket addresses, and CIDRs are skipped with a line-numbered warning. Invalid domain or regex lines fail initial validation. A running monitor keeps its last valid rules if a reload fails.

### Wildcard certificate names

Each certificate name (SAN) is matched separately. `*.example.org` stays one literal name, even if the same certificate also lists `api.example.org`.

- Both wildcard and concrete names under the domain: `domain:example.org`.
- Only the exact wildcard name: `re:^\*\.example\.org$`.
- Only the concrete hostname: `re:^api\.example\.org$`.

Test both names when a filter should distinguish them. Quote `'*.example.org'` when passing it to the CLI.

## Prove correctness before timing

List expected hits and misses per rule. Include near misses that would reveal loose boundaries, such as a suffix look-alike, a matching string inside another label, or an extra suffix. Add wildcard SANs and Punycode versions where relevant. Test a rule in isolation first because another rule in the same file can hide a false positive.

Run the offline hostname check against the candidate rules file. It uses the
same matcher as live monitoring and accepts Unicode, Punycode, and a leading
wildcard. It needs no certificates, database, network, or external tools.

```sh
cargo build --release --locked
./target/release/ct_rs --rules examples/rules.txt \
  --expect-match www.example.net \
  --expect-match '*.example.net' \
  --expect-miss otherexample.net \
  --expect-miss example.net.example
```

Replace the example rules and hostnames with your own. Repeat `--expect-match`
and `--expect-miss` for additional cases. Any failed expectation produces a
nonzero exit status. Use `--check-host HOST` to print `MATCH` or `MISS` without
an expectation. Quote wildcard names so the shell passes them literally.

A zero hit count on an arbitrary live sample proves little about correctness.
Start with known positives and near misses.

## Measure costs

```sh
cargo build --release --locked
./target/release/ct_rs --rule-audit --rules rules.txt --db matches.sqlite
cargo run --release --locked --example benchmark -- --rules rules.txt --passes 100
```

- **Rule audit** ranks individual rules slowest first by hosts/s and reports time per hostname and hits. It uses the 1,000 most recent fetched hostnames from SQLite when available, including nonmatches. With insufficient saved samples or no `--db`, it waits for 1,000 live hostnames. An audit can tell you which rules are expensive in isolation. Runtime matcher work is shared.
- **Benchmark** measures certificate parsing plus combined matching in memory, in entries/s. It reads pinned public CT tiles by default. Pass local DER paths after the options for a fixed corpus. For before/after comparisons, use the same release build, certificate inputs, and pass count. Repeat runs and compare medians. Check the match counts before interpreting speed changes.
- Report the rule file or diff, expected and actual hits and misses, the sample or corpus, and the measured rates. Separate isolated rule cost from combined matcher performance. Call out skipped IP filters, changed match counts, and any limits in what the sample covers.

See [src/rules.rs](../../../src/rules.rs) for matcher semantics and [examples/benchmark.rs](../../../examples/benchmark.rs) for the benchmark entry point.
