# Changelog

All notable changes to Sentinel are documented here.

## v0.2.0 - 2026-12-09

### Fixed

- Installed and release binaries now apply the default YAML rule pack. It was
  located through the build machine's source path or a `rules/` directory in
  the working directory, so outside the source tree scans ran without it.
- Scanning a repository that has an unrelated `rules/` directory (eslint,
  Snort, ...) no longer fails with "failed to parse rule".
- The GitHub Action passes its inputs to the shell through environment
  variables instead of interpolating them into the script.
- The README's action example pointed at a `v1` tag that does not exist; it
  now pins a release tag.

### Changed

- The default rule pack is compiled into the binary. Setting `rules_dir`
  still replaces it with your own rules.
- The minimum supported Rust version is now 1.88 (dependencies already
  required it), and CI checks it.
- Release binaries for Windows link the C runtime statically.
- Dependencies are updated past RUSTSEC-2026-0649, -0650 and -0659
  (serde_json), RUSTSEC-2026-0592 (url) and RUSTSEC-2026-0204
  (crossbeam-epoch). Tera's builtin filters, which pulled in chrono-tz and
  rand, are no longer compiled.

### Added

- Linux arm64 (`aarch64-unknown-linux-gnu`) release archives, supported by
  `scripts/install.sh`.
- `--help` describes every option, with examples and exit statuses.
- Release builds run each native binary against the examples before
  publishing, and release notes come from this changelog.

## v0.1.3 - 2026-06-07

### Fixed

- Fixed release smoke job invocation for Unix install scripts.
- Fixed Windows release zip layout and installer lookup for `sentinel.exe`.

## v0.1.2 - 2026-06-07

### Added

- CLI finding filters: `--severity`, `--only-rule`, and `--exclude-rule` for scan, CI, Claude, and Cursor commands.
- `sentinel rules validate <path>` for checking YAML rule packs before CI use.
- Release smoke jobs that install published Linux, macOS, and Windows archives and run a basic command check.

### Changed

- Dangerous MCP tool detections are consolidated to one finding per file with all dangerous tools listed in the description.
- GitHub workflow actions were updated to current major versions.

## v0.1.1 - 2026-06-07

### Added

- Shared AI config discovery for MCP, Claude Code, Cursor, OpenAI Agents, LangGraph, CrewAI, AutoGen, and generic agent files.
- Structured parsing for JSON, YAML, TOML, and fenced Markdown-adjacent config blocks.
- Low-noise detections for dangerous tool allowlists, broad permissions, approval bypass, unbounded autonomy, and explicit upload/webhook destinations.
- New stable built-in rule ids in the `AGENT###` and `EXFIL###` families.
- AI config fixtures and documentation for supported config patterns.

### Changed

- Expanded MCP and agent tool coverage while keeping generic source files out of the config analyzer.
- Extended scanner deduplication for overlapping autonomy and exfiltration findings.
- Updated package metadata to the `notzenco/sentinel` repository.

## v0.1.0 - 2026-06-06

### Added

- Offline-first Rust scanner workspace and `sentinel` CLI.
- Prompt injection, jailbreak, secret leakage, MCP, agent, and GitHub Actions checks.
- YAML v1 rule engine with text, regex, tool-name, config-key, path, and extension matching.
- Terminal, JSON, SARIF 2.1.0, and self-contained HTML reports.
- Config file loading with excludes, file-size limits, and local suppressions.
- GitHub Action, CI workflow, release packaging workflow, and install scripts.
- Architecture docs, ADRs, threat model, roadmap, security policy, and examples.
