"""Tests for terminal, JSON, Markdown, SARIF 2.1.0, and HTML reporters."""

from __future__ import annotations

import json

from pipeward.models import Finding, ScanResult, Severity
from pipeward.reporters import (
    SARIF_SCHEMA,
    format_scan_html,
    format_scan_json,
    format_scan_markdown,
    format_scan_sarif,
    format_scan_terminal,
)


def _sample_result() -> ScanResult:
    return ScanResult(
        files_scanned=["ci.yml"],
        findings=[
            Finding(
                rule_id="PW001",
                severity=Severity.ERROR,
                message='Potential <script>alert("xss")</script> injection | pipe',
                file="ci.yml",
                line=12,
                column=1,
                snippet='echo "<img src=x onerror=alert(1)>"',
                remediation="Use env: indirection.",
                job="build",
                step="echo",
            )
        ],
        suppressed_count=1,
    )


def test_sarif_210_schema_keys() -> None:
    raw = format_scan_sarif(_sample_result())
    data = json.loads(raw)
    assert data["$schema"] == SARIF_SCHEMA
    assert data["version"] == "2.1.0"
    assert len(data["runs"]) == 1
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "pipeward"
    assert len(run["tool"]["driver"]["rules"]) == 15
    assert len(run["results"]) == 1
    res = run["results"][0]
    assert res["ruleId"] == "PW001"
    assert res["level"] == "error"
    loc = res["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "ci.yml"
    assert loc["region"]["startLine"] == 12


def test_html_reporter_escapes_untrusted_content_and_has_no_external_cdns() -> None:
    html_out = format_scan_html(_sample_result())
    assert "<script>" not in html_out
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_out
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_out
    assert "http://" not in html_out
    assert "https://" not in html_out


def test_json_markdown_and_terminal_reporters() -> None:
    result = _sample_result()
    parsed = json.loads(format_scan_json(result))
    assert parsed["tool"] == "pipeward"
    assert parsed["total_findings"] == 1
    assert parsed["suppressed_count"] == 1

    md = format_scan_markdown(result)
    assert "## pipeward Security & Hygiene Scan" in md
    assert "PW001" in md
    assert "\\|" in md

    term = format_scan_terminal(result, color=False)
    assert "\033[" not in term
    assert "PW001" in term
    assert "1 suppressed" in term
