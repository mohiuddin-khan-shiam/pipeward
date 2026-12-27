"""Tests for .pipeward.json configuration loading and ignore lists."""

from __future__ import annotations

import json
from pathlib import Path

from pipeward.analyzer import analyze_paths, load_config
from pipeward.models import Severity


def test_load_config_from_directory(tmp_path: Path) -> None:
    cfg_path = tmp_path / ".pipeward.json"
    cfg_path.write_text(
        json.dumps(
            {
                "ignore": ["pw003", "PW008"],
                "allow_actions": ["actions/*"],
                "strict_pinning": True,
                "fail_on": "warning",
                "min_severity": "warning",
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(start_dir=tmp_path)
    assert cfg.ignore_rules == {"PW003", "PW008"}
    assert cfg.allow_actions == {"actions/*"}
    assert cfg.strict_pinning is True
    assert cfg.fail_on is Severity.WARNING
    assert cfg.min_severity is Severity.WARNING


def test_config_ignore_rules_suppresses_findings(tmp_path: Path) -> None:
    wf = tmp_path / "ci.yml"
    wf.write_text(
        """on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
""",
        encoding="utf-8",
    )
    cfg_path = tmp_path / ".pipeward.json"
    cfg_path.write_text(
        json.dumps({"ignore": ["PW003", "PW005", "PW007", "PW008"]}), encoding="utf-8"
    )
    cfg = load_config(start_dir=tmp_path)
    res = analyze_paths([wf], cfg)
    assert res.findings == []
    assert res.suppressed_count == 4
