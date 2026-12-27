"""End-to-end CLI tests verifying subcommands, flags, outputs, and exit codes."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeward import __version__
from pipeward.cli import main

ROOT = Path(__file__).resolve().parent.parent


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert __version__ in captured.out


def test_cli_scan_vulnerable_exits_1_and_hardened_exits_0(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code_vuln = main(
        ["scan", str(ROOT / "examples" / "vulnerable.yml"), "--fail-on", "error", "--no-color"]
    )
    assert code_vuln == 1
    out_vuln = capsys.readouterr().out
    assert "PW001" in out_vuln
    assert "PW002" in out_vuln
    assert "PW010" in out_vuln

    code_hard = main(
        ["scan", str(ROOT / "examples" / "hardened.yml"), "--fail-on", "warning", "--no-color"]
    )
    assert code_hard == 0
    out_hard = capsys.readouterr().out
    assert "0 findings" in out_hard


def test_cli_scan_self_workflows_pass() -> None:
    code = main(["scan", str(ROOT / ".github" / "workflows"), "--fail-on", "error", "--no-color"])
    assert code == 0


def test_cli_scan_out_sarif_and_min_severity(tmp_path: Path) -> None:
    out_file = tmp_path / "out.sarif"
    code = main(
        [
            "scan",
            str(ROOT / "examples" / "vulnerable.yml"),
            "--format",
            "sarif",
            "--min-severity",
            "critical",
            "--out",
            str(out_file),
        ]
    )
    assert code == 1
    sarif = json.loads(out_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert results
    assert all(r["properties"]["pipewardSeverity"] == "critical" for r in results)


def test_cli_scan_ignore_flag_allows_passing_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(
        [
            "scan",
            str(ROOT / "examples" / "vulnerable.yml"),
            "--ignore",
            "PW001,PW002,PW006,PW009,PW010",
            "--fail-on",
            "error",
            "--format",
            "json",
        ]
    )
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["counts"]["error"] == 0
    assert data["counts"]["critical"] == 0


def test_cli_summary_and_rules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["summary", str(ROOT / "examples"), "--format", "json"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["total_workflows"] == 2

    assert main(["rules", "--format", "json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert len(rules) == 15
