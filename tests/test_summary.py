"""Tests for workflow inventory, pinning rate, matrix fan-out, cost multiplier, and grading."""

from __future__ import annotations

from pipeward.loader import parse_workflow_text
from pipeward.summary import summarize_workflow

SHA_1 = "de0fac2e4500dabe0009e67214ff5f5447ce83dd"


def test_pinning_rate_and_matrix_cost_math() -> None:
    wf = f"""name: Matrix Demo
on:
  push:
  pull_request:
permissions:
  contents: read
concurrency:
  group: demo-${{{{ github.ref }}}}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 15
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest, macos-latest]
        python: ["3.11", "3.12"]
    steps:
      - uses: actions/checkout@{SHA_1} # v6.0.2
        with:
          persist-credentials: false
      - uses: actions/setup-python@v7
"""
    doc = parse_workflow_text(wf, path="matrix.yml")
    summary = summarize_workflow(doc)
    assert summary.matrix_combinations == 6
    assert summary.pinned_actions == 1
    assert summary.total_external_action_uses == 2
    assert summary.pinning_rate_pct == 50.0
    assert set(summary.runners) == {"ubuntu", "windows", "macos"}
    # Avg runner factor = (1 + 2 + 10) / 3 = 13/3; * 6 combos = 26.0
    assert summary.estimated_cost_multiplier == 26.0
    assert set(summary.unique_actions) == {"actions/checkout", "actions/setup-python"}
    assert summary.security_grade in {"A", "B", "C", "D", "F"}


def test_hardened_scores_grade_a_and_vulnerable_scores_f() -> None:
    from pathlib import Path

    from pipeward.loader import load_workflow

    root = Path(__file__).resolve().parent.parent
    hardened = summarize_workflow(load_workflow(root / "examples" / "hardened.yml"))
    vulnerable = summarize_workflow(load_workflow(root / "examples" / "vulnerable.yml"))

    assert hardened.security_grade == "A"
    assert hardened.pinning_rate_pct == 100.0
    assert hardened.finding_counts["warning"] == 0
    assert hardened.finding_counts["error"] == 0
    assert hardened.finding_counts["critical"] == 0

    assert vulnerable.security_grade == "F"
    assert vulnerable.pinning_rate_pct == 0.0
    assert vulnerable.finding_counts["critical"] >= 2
