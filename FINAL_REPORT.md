# Final Verification Report — `pipeward` v0.1.0

**Date:** 2026-12-27  
**Repository:** https://github.com/mohiuddin-khan-shiam/pipeward  
**Author:** S. M. Mohiuddin Khan Shiam  
**License:** MIT

## 1. Test, Lint, Format, and Type-Check Results

All checks executed locally via `uv run --offline` on CPython 3.12.13 (Windows 11):

| Check | Command | Result |
| --- | --- | --- |
| Unit & CLI tests | `uv run --offline pytest -v` | **36 passed in 0.89s** (exit 0) |
| Ruff lint | `uv run --offline ruff check .` | **All checks passed!** (exit 0) |
| Ruff format | `uv run --offline ruff format --check .` | **24 files already formatted** (exit 0) |
| Strict typing | `uv run --offline mypy src` | **Success: no issues found in 9 source files** (exit 0) |

Installed development toolchain versions (from `uv sync --extra dev`):
- `pyyaml==6.0.5` (sole runtime dependency)
- `pytest==9.2.0`
- `ruff==0.17.8`
- `mypy==2.5.0`
- `types-pyyaml==6.0.12.20261226`

## 2. CLI Verification Outputs

### `pipeward scan examples/vulnerable.yml --no-color` (exit `1`)

```text
SEVERITY  RULE   LOCATION                               MESSAGE
------------------------------------------------------------------------------------------------
WARNING   PW005  examples/vulnerable.yml:5              Workflow omits an explicit `permissions:` block; GITHUB_TOKEN may inherit overly broad repository defaults.
INFO      PW008  examples/vulnerable.yml:5              Workflow triggered by `push`/`pull_request` lacks a `concurrency:` cancellation group to abort superseded runs.
INFO      PW013  examples/vulnerable.yml:10             Cron schedule '0 * * * *' triggers at minute 0; consider an off-peak minute (e.g., '41 ...') to avoid queue congestion.
INFO      PW015  examples/vulnerable.yml:13             Top-level workflow env key 'UNUSED_DEMO_FLAG' appears unreferenced.
CRITICAL  PW010  examples/vulnerable.yml:14             Hardcoded GitHub classic token detected in env key 'DEMO_API_TOKEN'.
INFO      PW015  examples/vulnerable.yml:14             Top-level workflow env key 'DEMO_API_TOKEN' appears unreferenced.
WARNING   PW007  examples/vulnerable.yml:17             Job 'triage' omits `timeout-minutes:` (defaults to 360 minutes, risking runaway runner costs).
WARNING   PW012  examples/vulnerable.yml:18             Job 'triage' uses `self-hosted` runner on a pull_request/pull_request_target workflow.
ERROR     PW006  examples/vulnerable.yml:19             Job 'triage' grants 'permissions: write-all'.
WARNING   PW003  examples/vulnerable.yml:22             Action 'actions/checkout@v3' is not pinned to a 40-character commit SHA.
WARNING   PW004  examples/vulnerable.yml:22             Action 'actions/checkout' major v3 is deprecated (Node.js 16 / deprecated major version).
WARNING   PW011  examples/vulnerable.yml:22             `actions/checkout` does not set `persist-credentials: false` on a pull-request or read-only job.
CRITICAL  PW002  examples/vulnerable.yml:24             Workflow uses `pull_request_target` and checks out an untrusted PR head ref ('${{ github.event.pull_request.head.sha }}').
ERROR     PW001  examples/vulnerable.yml:28             Untrusted expression '${{ github.event.pull_request.title }}' is interpolated directly inside a `run:` shell command.
ERROR     PW009  examples/vulnerable.yml:29             Deprecated workflow command '::set-output' used in `run:` step.
WARNING   PW014  examples/vulnerable.yml:31             Inline suppression references unknown rule ID(s): PW999.
WARNING   PW007  examples/vulnerable.yml:35             Job 'follow-up' omits `timeout-minutes:` (defaults to 360 minutes, risking runaway runner costs).
WARNING   PW003  examples/vulnerable.yml:39             Action 'actions/setup-node@v3' is not pinned to a 40-character commit SHA.
WARNING   PW004  examples/vulnerable.yml:39             Action 'actions/setup-node' major v3 is deprecated (Node.js 16 / deprecated major version).
INFO      PW015  examples/vulnerable.yml:41             Duplicated run step 'Shared banner' (also in job 'triage'); consider extracting a reusable step/action.

Scanned 1 file(s) | 20 finding(s): 2 critical, 3 error, 10 warning, 5 info
```

Every rule in `PW001`–`PW015` fired accurately on `examples/vulnerable.yml`.

### `pipeward scan examples/hardened.yml --no-color` (exit `0`)

```text
pipeward v0.1.0: Scanned 1 file(s) — 0 findings.
```

### `pipeward scan .github/workflows --no-color` (exit `0`)

```text
pipeward v0.1.0: Scanned 2 file(s) — 0 findings.
```

### `pipeward summary examples/` (exit `0`)

```text
pipeward v0.1.0 — Workflow Inventory Summary
Workflows: 2 | Unique actions: 4 | SHA pinning: 60.0% (3/5) | Est. cost mult.: 2.00x | Overall grade: D

WORKFLOW                           GRADE  PIN%    MATRIX  COST    RUNNERS          TRIGGERS
----------------------------------------------------------------------------------------------------
examples/hardened.yml              A      100.0% 1         1.0x ubuntu           push, pull_request
examples/vulnerable.yml            F        0.0% 2         1.0x self-hosted, ... push, pull_request_target, schedule
```

## 3. Notes & Limitations

- Action commit SHAs used in `.github/workflows/*.yml` and `examples/hardened.yml` (`actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd`, `actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0`, `astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951`) were collected from public web references during offline authoring; verify them against GitHub API / releases on first push (Dependabot is configured to keep them updated weekly).
- `pipeward` operates purely offline using `yaml.SafeLoader` with zero workflow execution and zero network access.
- `uv.lock` is generated and kept up to date via `uv sync --extra dev`.
