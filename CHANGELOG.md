# Changelog

All notable changes to `pipeward` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

### Added

- Line-aware, zero-execution YAML parser (`pipeward.loader`) using `yaml.SafeLoader` with YAML 1.1 `on:` normalization and composite `action.yml` support.
- Static analysis rule engine (`pipeward.analyzer`, `pipeward.rules`) implementing `PW001`–`PW015` covering script injection, `pull_request_target` checkouts, SHA pinning, deprecated actions/Node runtimes, permissions, timeouts, concurrency, deprecated commands, hardcoded secrets, `persist-credentials`, self-hosted PR runners, cron validation/congestion, inline ignore auditing, and unused env/duplicate step hygiene.
- Workflow inventory and grading engine (`pipeward.summary`) reporting triggers, runner OS breakdown, matrix fan-out multipliers, SHA pinning rate, estimated relative cost multiplier, and security grade (`A`–`F`).
- Reporters (`pipeward.reporters`) for terminal (ANSI-safe), JSON, Markdown, SARIF 2.1.0, and self-contained dark-mode HTML (zero external CDNs, HTML-escaped).
- CLI (`pipeward.cli`) supporting `scan`, `summary`, `rules`, and `--version`, plus `.pipeward.json` configuration and inline `# pipeward: ignore=...` comments.
- Example workflows (`examples/vulnerable.yml`, `examples/hardened.yml`), GitHub Actions CI & weekly maintenance workflows, Dependabot config, templates, and documentation.
