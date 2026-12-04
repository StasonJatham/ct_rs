# Contributing to ct_rs

Use the [issue forms](https://github.com/StasonJatham/ct_rs/issues/new/choose)
to report a bug or propose a change. For matching problems, include the
smallest rules file and hostname that reproduce the behavior. For CT source
problems, include the public log URL and relevant lines from `-D monitor.log`.

## Check your change

From the repository root with stable Rust installed, run:

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --release
```

The test suite runs without live CT sources. To verify a filter without opening
a network connection, use the [rule authoring skill](.agents/skills/ct-rs-rules/SKILL.md)
or run `ct_rs --expect-match HOST --expect-miss HOST` with your rules file.

In your pull request, explain the change, list the checks you ran, and link
any related issue. For performance claims, include the corpus, command, and
before-and-after results from the same setup.

Contributions are licensed under the project's [MIT License](LICENSE).
