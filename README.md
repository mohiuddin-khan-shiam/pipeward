<p align="center">
  <img src="assets/logo.svg" alt="pipeward logo" width="112" height="112">
</p>

<h1 align="center">pipeward</h1>

<p align="center">
  Zero-execution GitHub Actions security, deprecation, permissions, and cost-hygiene linter with SARIF and Markdown reporting.
</p>

<p align="center">
  <a href="https://github.com/mohiuddin-khan-shiam/pipeward/actions/workflows/ci.yml"><img src="https://github.com/mohiuddin-khan-shiam/pipeward/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.10%2B-3776ab.svg" alt="Python 3.10+"></a>
  <a href="https://github.com/mohiuddin-khan-shiam/pipeward/releases"><img src="https://img.shields.io/badge/version-0.1.0-informational.svg" alt="Version 0.1.0"></a>
</p>

---

## Why `pipeward`?

GitHub Actions workflows frequently accumulate silent security and billing risks: script injections via `${{ github.event.* }}`, privileged `pull_request_target` checkouts, floating action tags, Node.js 16/20 deprecations, missing `permissions:` blocks, omitted `timeout-minutes:`, and hardcoded secrets.

`pipeward` parses `.github/workflows/*.yml|*.yaml` and composite `action.yml` files using **`yaml.SafeLoader`** with AST line tracking — **never executing workflow code and making zero network requests**.

## Installation

```bash
# With uv (recommended)
uv tool install pipeward

# From source (editable development install)
uv sync --extra dev
```

Or with `pip`:

```bash
pip install -e ".[dev]"
```

## Quick Start

```bash
# Scan the current repository's .github/workflows/ directory
pipeward scan .github/workflows

# Scan an example file and fail CI on errors or critical findings
pipeward scan examples/vulnerable.yml --fail-on error

# Emit SARIF 2.1.0 for GitHub Code Scanning
pipeward scan .github/workflows --format sarif --out pipeward.sarif

# Emit a self-contained dark-mode HTML report (zero external CDNs)
pipeward scan examples/vulnerable.yml --format html --out report.html

# Emit Markdown for $GITHUB_STEP_SUMMARY
pipeward scan .github/workflows --format markdown

# Inventory triggers, runners, matrix fan-out, SHA pinning rate, and grade (A–F)
pipeward summary examples/

# List all built-in rules
pipeward rules --format markdown
```

## Rule Catalog (`PW001`–`PW015`)

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| `PW001` | `ERROR` | security | Script injection via untrusted `${{ github.event.* }}` / `${{ github.head_ref }}` in `run:` |
| `PW002` | `CRITICAL` | security | Dangerous `pull_request_target` trigger with checkout of untrusted PR head ref/SHA |
| `PW003` | `WARNING` | supply-chain | Unpinned third-party action (mutable branch/tag instead of 40-char commit SHA) |
| `PW004` | `WARNING` / `INFO` | deprecation | Deprecated action major versions (Node.js 16 EOL as warning; Node.js 20 advisories as info) |
| `PW005` | `WARNING` | permissions | Missing explicit `permissions:` block at workflow or job level |
| `PW006` | `ERROR` | permissions | Overly broad `permissions: write-all` or write scopes on read-only/untrusted triggers |
| `PW007` | `WARNING` | cost-hygiene | Missing `timeout-minutes:` on a job (360-minute runaway default) |
| `PW008` | `INFO` | cost-hygiene | Missing `concurrency:` cancellation group on `push`/`pull_request` workflows |
| `PW009` | `ERROR` | deprecation | Deprecated workflow commands (`::set-output`, `::save-state`, `::set-env`, `::add-path`) |
| `PW010` | `CRITICAL` | secrets | Hardcoded credential/token patterns (`ghp_`, `github_pat_`, `AKIA`, `sk-`, `xox*-`, Bearer, PEM) |
| `PW011` | `WARNING` | security | `actions/checkout` without `persist-credentials: false` on PR or read-only jobs |
| `PW012` | `WARNING` | security | `runs-on: self-hosted` combined with `pull_request` / `pull_request_target` |
| `PW013` | `INFO` | cost-hygiene | Cron syntax validation (5 POSIX fields) and round-minute (`0 * * * *`) congestion hint |
| `PW014` | `WARNING` | config | Inline `# pipeward: ignore=...` directive errors (malformed, unknown ID, stale, or critical suppression) |
| `PW015` | `INFO` | maintainability | Unreferenced top-level workflow `env:` keys and duplicated step patterns |

## Configuration & Suppressions

### Inline Comments

Suppress a finding on the same line or the immediately following non-blank, non-comment line:

```yaml
- name: Checkout repository
  uses: actions/checkout@v6 # pipeward: ignore=PW003
```

Malformed, unknown, stale, or `critical`-rule inline suppressions emit `PW014` warnings so suppressions stay auditable.

### `.pipeward.json`

Place a `.pipeward.json` file at your repository root (or pass `--config path/to/config.json`):

```json
{
  "ignore": ["PW008"],
  "allow_actions": ["actions/*"],
  "strict_pinning": false,
  "fail_on": "error",
  "min_severity": "info"
}
```

Use `--strict-pinning` to enforce 40-character SHA pinning for all external actions (bypassing `allow_actions`) and `@sha256:` digests for `docker://` actions.

## GitHub Actions Integration

```yaml
- name: Scan workflows with pipeward
  run: |
    uvx pipeward scan .github/workflows --format markdown --fail-on error >> "$GITHUB_STEP_SUMMARY"
```

## Examples

- [`examples/vulnerable.yml`](examples/vulnerable.yml) — intentionally insecure workflow exercising rules `PW001`–`PW015`.
- [`examples/hardened.yml`](examples/hardened.yml) — exemplary hardened workflow achieving Grade `A` (0 warnings, 0 errors).

## Documentation

- [Project Identity](PROJECT_IDENTITY.md)
- [Verification Report](FINAL_REPORT.md)
- [Changelog](CHANGELOG.md)
- [Roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)

## License

MIT — Copyright (c) 2026 S. M. Mohiuddin Khan Shiam. See [LICENSE](LICENSE).
