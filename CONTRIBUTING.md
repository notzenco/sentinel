# Contributing

## Development Setup

Sentinel uses a Rust workspace. Install stable Rust, then run:

```bash
cargo test --workspace
```

Before opening a pull request:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## Rule Contributions

Rules live under `crates/rules/pack/` and must use `version: 1`. They are compiled into the binary, so list a new file in `BUNDLED_RULES` in `crates/rules/src/lib.rs`; a test fails until you do. A rule should include:

- a stable `id`
- clear `name`, `description`, and `recommendation`
- conservative severity and confidence
- tests or example fixtures when the rule covers a new risk class

Rules should avoid matching secrets by value in output. Findings must identify the location and remediation without copying sensitive content into report text.

## Commit Messages

Use Conventional Commits:

```text
feat(scanner): add prompt injection analyzer
fix(secret): avoid duplicate entropy findings
docs(threat-model): document SARIF trust boundary
```

Do not add AI attribution trailers to commit messages or pull request descriptions.
