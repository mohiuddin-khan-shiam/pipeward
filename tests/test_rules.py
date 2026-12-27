"""Exhaustive unit tests for rules PW001 through PW015."""

from __future__ import annotations

from pipeward.analyzer import analyze_workflow
from pipeward.loader import parse_workflow_text
from pipeward.models import Config, Severity
from pipeward.rules import RULES

VALID_SHA = "de0fac2e4500dabe0009e67214ff5f5447ce83dd"


def _scan(
    yaml_text: str, config: Config | None = None, path: str = "test.yml"
) -> tuple[list[str], list[Severity], int]:
    doc = parse_workflow_text(yaml_text, path=path)
    findings, suppressed = analyze_workflow(doc, config)
    return [f.rule_id for f in findings], [f.severity for f in findings], suppressed


def test_registry_has_all_15_rules() -> None:
    expected = {f"PW{i:03d}" for i in range(1, 16)}
    assert set(RULES.keys()) == expected


def test_pw001_script_injection_detected_and_env_fix_clean() -> None:
    bad = """on: issues
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""
    ids, sevs, _ = _scan(bad)
    assert "PW001" in ids
    assert sevs[ids.index("PW001")] is Severity.ERROR

    good = """on: issues
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: printf '%s\\n' "$ISSUE_TITLE"
"""
    good_ids, _, _ = _scan(good)
    assert "PW001" not in good_ids


def test_pw002_pull_request_target_head_checkout() -> None:
    bad = f"""on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{VALID_SHA} # v6.0.2
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
          persist-credentials: false
"""
    ids, sevs, _ = _scan(bad)
    assert "PW002" in ids
    assert sevs[ids.index("PW002")] is Severity.CRITICAL

    safe = f"""on: pull_request_target
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{VALID_SHA} # v6.0.2
        with:
          persist-credentials: false
"""
    safe_ids, _, _ = _scan(safe)
    assert "PW002" not in safe_ids


def test_pw003_unpinned_action_allowlist_and_strict_pinning() -> None:
    wf = """on: workflow_dispatch
permissions:
  contents: read
jobs:
  run:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - uses: docker://alpine:latest
"""
    ids, sevs, _ = _scan(wf)
    assert ids.count("PW003") == 1
    assert sevs[ids.index("PW003")] is Severity.WARNING

    allow_cfg = Config(allow_actions={"actions/*"})
    allow_ids, _, _ = _scan(wf, allow_cfg)
    assert "PW003" not in allow_ids

    strict_cfg = Config(allow_actions={"actions/*"}, strict_pinning=True)
    strict_ids, _, _ = _scan(wf, strict_cfg)
    assert strict_ids.count("PW003") == 2


def test_pw004_deprecated_versions_warning_and_info() -> None:
    wf = """on: workflow_dispatch
permissions:
  contents: read
jobs:
  dep:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v3
        with:
          persist-credentials: false
      - uses: actions/upload-artifact@v3
      - uses: actions/setup-python@v4
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@v5
"""
    doc = parse_workflow_text(wf)
    findings, _ = analyze_workflow(doc)
    pw004 = [f for f in findings if f.rule_id == "PW004"]
    warnings = [f for f in pw004 if f.severity is Severity.WARNING]
    infos = [f for f in pw004 if f.severity is Severity.INFO]
    assert len(warnings) == 3
    assert len(infos) == 2


def test_pw005_missing_permissions() -> None:
    wf = """on: workflow_dispatch
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
    ids, sevs, _ = _scan(wf)
    assert "PW005" in ids
    assert sevs[ids.index("PW005")] is Severity.WARNING

    wf_job_level = """on: workflow_dispatch
jobs:
  j:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
    ok_ids, _, _ = _scan(wf_job_level)
    assert "PW005" not in ok_ids


def test_pw006_overly_broad_permissions() -> None:
    wf_all = """on: push
permissions: write-all
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
    ids, sevs, _ = _scan(wf_all)
    assert "PW006" in ids
    assert sevs[ids.index("PW006")] is Severity.ERROR

    wf_pr_write = """on: pull_request
permissions:
  contents: write
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
    pr_ids, _, _ = _scan(wf_pr_write)
    assert "PW006" in pr_ids


def test_pw007_missing_timeout_minutes() -> None:
    wf = """on: workflow_dispatch
permissions:
  contents: read
jobs:
  slow:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
    ids, sevs, _ = _scan(wf)
    assert "PW007" in ids
    assert sevs[ids.index("PW007")] is Severity.WARNING


def test_pw008_missing_concurrency() -> None:
    wf = """on: push
permissions:
  contents: read
jobs:
  ci:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""
    ids, sevs, _ = _scan(wf)
    assert "PW008" in ids
    assert sevs[ids.index("PW008")] is Severity.INFO


def test_pw009_deprecated_workflow_commands() -> None:
    wf = """on: workflow_dispatch
permissions:
  contents: read
jobs:
  cmds:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: |
          echo "::set-output name=a::1"
          echo "::save-state name=b::2"
          echo "::set-env name=c::3"
          echo "::add-path::/tmp/bin"
"""
    doc = parse_workflow_text(wf)
    findings, _ = analyze_workflow(doc)
    pw009 = [f for f in findings if f.rule_id == "PW009"]
    assert len(pw009) == 4
    assert all(f.severity is Severity.ERROR for f in pw009)


def test_pw010_hardcoded_secrets_and_safe_secret_ref() -> None:
    synthetic_ghp = "ghp_" + "A" * 36
    synthetic_aws = "AKIA" + "0123456789ABCDEF"
    synthetic_sk = "sk-" + "x" * 28
    wf = f"""on: workflow_dispatch
permissions:
  contents: read
env:
  GH_TOKEN: {synthetic_ghp}
  AWS_KEY: {synthetic_aws}
  SAFE_TOKEN: ${{{{ secrets.API_TOKEN }}}}
jobs:
  sec:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: |
          curl -H "Authorization: Bearer abcdefghijklmnopqrstuvwx" https://example.com
          echo "$GH_TOKEN $AWS_KEY $SAFE_TOKEN {synthetic_sk}"
"""
    doc = parse_workflow_text(wf)
    findings, _ = analyze_workflow(doc)
    pw010 = [f for f in findings if f.rule_id == "PW010"]
    assert len(pw010) == 4
    assert all(f.severity is Severity.CRITICAL for f in pw010)
    # Secret values must be redacted in snippets
    assert all(synthetic_ghp not in (f.snippet or "") for f in pw010)


def test_pw011_checkout_persist_credentials() -> None:
    wf = f"""on: pull_request
permissions:
  contents: read
concurrency:
  group: pr-${{{{ github.ref }}}}
  cancel-in-progress: true
jobs:
  ci:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{VALID_SHA} # v6.0.2
"""
    ids, sevs, _ = _scan(wf)
    assert "PW011" in ids
    assert sevs[ids.index("PW011")] is Severity.WARNING


def test_pw012_self_hosted_on_pr() -> None:
    wf = """on: pull_request
permissions:
  contents: read
concurrency:
  group: pr-${{ github.ref }}
  cancel-in-progress: true
jobs:
  ci:
    runs-on: [self-hosted, linux]
    timeout-minutes: 10
    steps:
      - run: echo hi
"""
    ids, sevs, _ = _scan(wf)
    assert "PW012" in ids
    assert sevs[ids.index("PW012")] is Severity.WARNING


def test_pw013_cron_validation_and_congestion() -> None:
    wf_round = """on:
  schedule:
    - cron: '0 * * * *'
permissions:
  contents: read
jobs:
  cronjob:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo tick
"""
    ids_r, sevs_r, _ = _scan(wf_round)
    assert "PW013" in ids_r
    assert sevs_r[ids_r.index("PW013")] is Severity.INFO

    wf_bad = """on:
  schedule:
    - cron: '0 * * *'
permissions:
  contents: read
jobs:
  cronjob:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo tick
"""
    doc = parse_workflow_text(wf_bad)
    findings, _ = analyze_workflow(doc)
    pw013_bad = [f for f in findings if f.rule_id == "PW013"]
    assert len(pw013_bad) == 1
    assert "expected 5 fields" in pw013_bad[0].message

    wf_good = """on:
  schedule:
    - cron: '41 4 * * 1'
permissions:
  contents: read
jobs:
  cronjob:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo tick
"""
    good_ids, _, _ = _scan(wf_good)
    assert "PW013" not in good_ids


def test_pw014_inline_ignores_valid_stale_unknown_and_critical() -> None:
    # Valid inline ignore silently suppresses PW003 without firing PW014
    wf_valid = """on: workflow_dispatch
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v6 # pipeward: ignore=PW003
        with:
          persist-credentials: false
"""
    ids_v, _, sup_v = _scan(wf_valid)
    assert "PW003" not in ids_v
    assert "PW014" not in ids_v
    assert sup_v == 1

    # Stale, unknown, malformed, and critical suppression emit PW014
    wf_issues = f"""on: workflow_dispatch
permissions:
  contents: read
env:
  SECRET_TOK: ghp_{"B" * 36} # pipeward: ignore=PW010
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@{VALID_SHA} # pipeward: ignore=PW003
        with:
          persist-credentials: false
      # pipeward: ignore=PW999
      - run: echo ok
      # pipeward: ignore=
      - run: echo ok2
"""
    doc = parse_workflow_text(wf_issues)
    findings, sup_i = analyze_workflow(doc)
    pw014 = [f for f in findings if f.rule_id == "PW014"]
    assert sup_i >= 1
    assert len(pw014) == 4


def test_pw015_unused_env_and_duplicate_steps() -> None:
    wf = """on: workflow_dispatch
permissions:
  contents: read
env:
  USED_KEY: hello
  DEAD_KEY: goodbye
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Banner
        run: echo "$USED_KEY shared diagnostic output"
  b:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Banner
        run: echo "$USED_KEY shared diagnostic output"
"""
    doc = parse_workflow_text(wf)
    findings, _ = analyze_workflow(doc)
    pw015 = [f for f in findings if f.rule_id == "PW015"]
    messages = [f.message for f in pw015]
    assert any("DEAD_KEY" in m for m in messages)
    assert not any("USED_KEY" in m for m in messages)
    assert any("Duplicated" in m for m in messages)
