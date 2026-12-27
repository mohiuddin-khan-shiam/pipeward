"""Output formatters: Terminal, JSON, Markdown, SARIF 2.1.0, and dark-mode HTML."""

from __future__ import annotations

import html
import json
import sys
from typing import Any

from pipeward import __version__
from pipeward.models import RuleDefinition, ScanResult, Severity, SummaryReport
from pipeward.rules import all_rules

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
_REPO_URL = "https://github.com/mohiuddin-khan-shiam/pipeward"

_ANSI_COLORS = {
    Severity.CRITICAL: "\033[1;35m",
    Severity.ERROR: "\033[1;31m",
    Severity.WARNING: "\033[1;33m",
    Severity.INFO: "\033[36m",
}
_ANSI_RESET = "\033[0m"
_ANSI_DIM = "\033[2m"
_ANSI_BOLD = "\033[1m"


def _use_color(color: bool | None) -> bool:
    if color is not None:
        return color
    return sys.stdout.isatty()


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: max(1, width - 3)] + "..."


# ---------------------------------------------------------------------------
# Scan reporters
# ---------------------------------------------------------------------------


def format_scan_terminal(result: ScanResult, *, color: bool | None = None) -> str:
    """Format scan findings as a clean, ANSI-safe terminal table."""
    ansi = _use_color(color)
    lines: list[str] = []

    if not result.findings:
        lines.append(
            f"pipeward v{__version__}: Scanned {len(result.files_scanned)} file(s) — 0 findings."
        )
        if result.suppressed_count:
            lines.append(f"Suppressed findings: {result.suppressed_count}")
        return "\n".join(lines)

    header = f"{'SEVERITY':<9} {'RULE':<6} {'LOCATION':<38} MESSAGE"
    sep = "-" * 96
    lines.append(_ANSI_BOLD + header + _ANSI_RESET if ansi else header)
    lines.append(_ANSI_DIM + sep + _ANSI_RESET if ansi else sep)

    for finding in result.findings:
        sev_label = finding.severity.value.upper()
        if ansi:
            sev_cell = f"{_ANSI_COLORS[finding.severity]}{sev_label:<9}{_ANSI_RESET}"
        else:
            sev_cell = f"{sev_label:<9}"
        location = _truncate(f"{finding.file}:{finding.line}", 38)
        lines.append(f"{sev_cell} {finding.rule_id:<6} {location:<38} {finding.message}")

    counts = result.counts_by_severity
    summary_line = (
        f"\nScanned {len(result.files_scanned)} file(s) | "
        f"{len(result.findings)} finding(s): "
        f"{counts['critical']} critical, {counts['error']} error, "
        f"{counts['warning']} warning, {counts['info']} info"
    )
    if result.suppressed_count:
        summary_line += f" | {result.suppressed_count} suppressed"
    lines.append(summary_line)
    return "\n".join(lines)


def format_scan_json(result: ScanResult) -> str:
    """Serialize scan result to indented JSON."""
    payload = {
        "tool": "pipeward",
        "version": __version__,
        **result.to_dict(),
    }
    return json.dumps(payload, indent=2)


def format_scan_markdown(result: ScanResult) -> str:
    """Format scan findings as GitHub-flavored Markdown for job summaries."""
    counts = result.counts_by_severity
    lines: list[str] = [
        "## pipeward Security & Hygiene Scan",
        "",
        (
            f"**Files scanned:** {len(result.files_scanned)} | "
            f"**Total findings:** {len(result.findings)} | "
            f"**Critical:** {counts['critical']} | "
            f"**Error:** {counts['error']} | "
            f"**Warning:** {counts['warning']} | "
            f"**Info:** {counts['info']}"
        ),
        "",
    ]

    if result.suppressed_count:
        lines.append(f"*Suppressed findings:* {result.suppressed_count}")
        lines.append("")

    if not result.findings:
        lines.append("No findings detected.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Location | Message |",
            "| --- | --- | --- | --- |",
        ]
    )
    for f in result.findings:
        msg = f.message.replace("|", "\\|").replace("\n", " ")
        loc = f"`{f.file}:{f.line}`"
        lines.append(f"| `{f.severity.value.upper()}` | `{f.rule_id}` | {loc} | {msg} |")
    return "\n".join(lines)


def format_scan_sarif(result: ScanResult) -> str:
    """Format scan findings as a SARIF 2.1.0 JSON document."""
    rules_list = []
    for rule in all_rules():
        rule_entry: dict[str, Any] = {
            "id": rule.rule_id,
            "name": rule.rule_id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation},
            "defaultConfiguration": {"level": rule.default_severity.sarif_level},
            "properties": {
                "category": rule.category,
                "severity": rule.default_severity.value,
                "tags": ["github-actions", rule.category],
            },
        }
        if rule.doc_url:
            rule_entry["helpUri"] = rule.doc_url
        if rule.cwe:
            rule_entry["properties"]["cwe"] = rule.cwe
        rules_list.append(rule_entry)

    sarif_results: list[dict[str, Any]] = []
    for f in result.findings:
        region: dict[str, Any] = {"startLine": max(1, f.line), "startColumn": max(1, f.column)}
        if f.snippet:
            region["snippet"] = {"text": f.snippet}
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": region,
                        }
                    }
                ],
                "properties": {
                    "pipewardSeverity": f.severity.value,
                    **({"job": f.job} if f.job else {}),
                    **({"step": f.step} if f.step else {}),
                },
            }
        )

    payload: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pipeward",
                        "version": __version__,
                        "informationUri": _REPO_URL,
                        "rules": rules_list,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(payload, indent=2)


def format_scan_html(result: ScanResult) -> str:
    """Render a self-contained dark-mode HTML report with zero external CDNs."""
    counts = result.counts_by_severity
    esc = html.escape

    rows_html: list[str] = []
    for f in result.findings:
        sev = f.severity.value
        snippet_block = f'<pre class="snippet">{esc(f.snippet)}</pre>' if f.snippet else ""
        rem_block = (
            f'<div class="remediation">Fix: {esc(f.remediation)}</div>' if f.remediation else ""
        )
        rows_html.append(
            "<tr>"
            f'<td><span class="badge badge-{esc(sev)}">{esc(sev.upper())}</span></td>'
            f'<td class="mono">{esc(f.rule_id)}</td>'
            f'<td class="mono">{esc(f.file)}:{f.line}</td>'
            f"<td>{esc(f.message)}{snippet_block}{rem_block}</td>"
            "</tr>"
        )

    table_body = (
        "\n".join(rows_html)
        if rows_html
        else '<tr><td colspan="4" class="empty">No findings detected.</td></tr>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pipeward Report v{esc(__version__)}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #0d1117;
    --surface: #161b22;
    --border: #30363d;
    --text: #e6edf3;
    --muted: #8b949e;
    --critical: #d2a8ff;
    --critical-bg: #3b1e5a;
    --error: #ff7b72;
    --error-bg: #4a1c1a;
    --warning: #e3b341;
    --warning-bg: #3f2f0b;
    --info: #79c0ff;
    --info-bg: #102a43;
    --ok: #3fb950;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 2rem;
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  header {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 1rem;
    margin-bottom: 1.5rem;
    border-bottom: 1px solid var(--border);
    padding-bottom: 1rem;
  }}
  h1 {{ margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }}
  .meta {{ color: var(--muted); font-size: 0.9rem; }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
    gap: 0.75rem;
    margin-bottom: 1.5rem;
  }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.9rem 1rem;
  }}
  .card .label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; }}
  .card .value {{ font-size: 1.45rem; font-weight: 700; margin-top: 0.2rem; }}
  .card.crit .value {{ color: var(--critical); }}
  .card.err .value {{ color: var(--error); }}
  .card.warn .value {{ color: var(--warning); }}
  .card.inf .value {{ color: var(--info); }}
  table {{
    width: 100%;
    border-collapse: collapse;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }}
  th, td {{
    padding: 0.7rem 0.9rem;
    text-align: left;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    font-size: 0.9rem;
  }}
  th {{
    color: var(--muted);
    font-size: 0.75rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }}
  tr:last-child td {{ border-bottom: none; }}
  .mono {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.84rem;
  }}
  .badge {{
    display: inline-block;
    padding: 0.15rem 0.5rem;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.04em;
  }}
  .badge-critical {{ color: var(--critical); background: var(--critical-bg); }}
  .badge-error {{ color: var(--error); background: var(--error-bg); }}
  .badge-warning {{ color: var(--warning); background: var(--warning-bg); }}
  .badge-info {{ color: var(--info); background: var(--info-bg); }}
  .snippet {{
    margin: 0.45rem 0 0;
    padding: 0.45rem 0.65rem;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.8rem;
    overflow-x: auto;
    white-space: pre-wrap;
    word-break: break-word;
  }}
  .remediation {{ color: var(--muted); font-size: 0.82rem; margin-top: 0.35rem; }}
  .empty {{ text-align: center; color: var(--ok); padding: 2rem; }}
  footer {{ margin-top: 1.5rem; color: var(--muted); font-size: 0.8rem; }}
</style>
</head>
<body>
  <header>
    <h1>pipeward Security &amp; Hygiene Report</h1>
    <div class="meta">
      v{esc(__version__)} &middot; {len(result.files_scanned)} file(s) scanned
      &middot; {result.suppressed_count} suppressed
    </div>
  </header>
  <section class="cards">
    <div class="card">
      <div class="label">Total</div><div class="value">{len(result.findings)}</div>
    </div>
    <div class="card crit">
      <div class="label">Critical</div><div class="value">{counts["critical"]}</div>
    </div>
    <div class="card err">
      <div class="label">Error</div><div class="value">{counts["error"]}</div>
    </div>
    <div class="card warn">
      <div class="label">Warning</div><div class="value">{counts["warning"]}</div>
    </div>
    <div class="card inf">
      <div class="label">Info</div><div class="value">{counts["info"]}</div>
    </div>
  </section>
  <table>
    <thead>
      <tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
  <footer>Generated locally by pipeward &mdash; zero execution, zero external requests.</footer>
</body>
</html>
"""


def format_scan(result: ScanResult, fmt: str, *, color: bool | None = None) -> str:
    """Dispatch scan result formatting by format name."""
    normalized = fmt.strip().lower()
    if normalized == "terminal":
        return format_scan_terminal(result, color=color)
    if normalized == "json":
        return format_scan_json(result)
    if normalized == "markdown":
        return format_scan_markdown(result)
    if normalized == "sarif":
        return format_scan_sarif(result)
    if normalized == "html":
        return format_scan_html(result)
    raise ValueError(f"Unsupported format: '{fmt}'")


# ---------------------------------------------------------------------------
# Summary reporters
# ---------------------------------------------------------------------------


def format_summary_terminal(report: SummaryReport) -> str:
    """Format workflow inventory summary as a readable terminal table."""
    lines: list[str] = [
        f"pipeward v{__version__} — Workflow Inventory Summary",
        f"Workflows: {report.total_workflows} | "
        f"Unique actions: {len(report.unique_external_actions)} | "
        f"SHA pinning: {report.overall_pinning_rate_pct:.1f}% "
        f"({report.pinned_external_action_uses}/{report.total_external_action_uses}) | "
        f"Est. cost mult.: {report.total_estimated_cost_multiplier:.2f}x | "
        f"Overall grade: {report.overall_security_grade}",
        "",
    ]
    if not report.workflows:
        lines.append("No workflow files found.")
        return "\n".join(lines)

    lines.append(
        f"{'WORKFLOW':<34} {'GRADE':<6} {'PIN%':<7} {'MATRIX':<7} "
        f"{'COST':<7} {'RUNNERS':<16} TRIGGERS"
    )
    lines.append("-" * 100)
    for wf in report.workflows:
        wf_name = _truncate(wf.file, 34)
        runners = _truncate(", ".join(wf.runners) or "-", 16)
        triggers = ", ".join(wf.triggers) or ("composite" if wf.is_composite_action else "-")
        lines.append(
            f"{wf_name:<34} {wf.security_grade:<6} {wf.pinning_rate_pct:>5.1f}% "
            f"{wf.matrix_combinations:<7} {wf.estimated_cost_multiplier:>5.1f}x "
            f"{runners:<16} {triggers}"
        )
    return "\n".join(lines)


def format_summary_json(report: SummaryReport) -> str:
    """Serialize summary report to indented JSON."""
    payload = {"tool": "pipeward", "version": __version__, **report.to_dict()}
    return json.dumps(payload, indent=2)


def format_summary_markdown(report: SummaryReport) -> str:
    """Format summary report as GitHub-flavored Markdown."""
    lines: list[str] = [
        "## pipeward Workflow Inventory Summary",
        "",
        (
            f"**Workflows:** {report.total_workflows} | "
            f"**Unique external actions:** {len(report.unique_external_actions)} | "
            f"**SHA pinning rate:** {report.overall_pinning_rate_pct:.1f}% "
            f"({report.pinned_external_action_uses}/{report.total_external_action_uses}) | "
            f"**Estimated cost multiplier:** {report.total_estimated_cost_multiplier:.2f}x | "
            f"**Overall grade:** `{report.overall_security_grade}`"
        ),
        "",
    ]
    if not report.workflows:
        lines.append("No workflow files found.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Workflow | Grade | Pinning | Matrix | Cost Mult. | Runners | Triggers |",
            "| --- | :---: | :---: | :---: | :---: | --- | --- |",
        ]
    )
    for wf in report.workflows:
        runners = ", ".join(wf.runners) or "-"
        triggers = ", ".join(wf.triggers) or ("composite" if wf.is_composite_action else "-")
        lines.append(
            f"| `{wf.file}` | `{wf.security_grade}` | {wf.pinning_rate_pct:.1f}% | "
            f"{wf.matrix_combinations} | {wf.estimated_cost_multiplier:.2f}x | "
            f"{runners} | {triggers} |"
        )
    return "\n".join(lines)


def format_summary(report: SummaryReport, fmt: str) -> str:
    """Dispatch summary formatting by format name."""
    normalized = fmt.strip().lower()
    if normalized == "terminal":
        return format_summary_terminal(report)
    if normalized == "json":
        return format_summary_json(report)
    if normalized == "markdown":
        return format_summary_markdown(report)
    raise ValueError(f"Unsupported format: '{fmt}'")


# ---------------------------------------------------------------------------
# Rules catalog reporters
# ---------------------------------------------------------------------------


def format_rules(rules: list[RuleDefinition], fmt: str) -> str:
    """Format the built-in rule registry as terminal, JSON, or Markdown."""
    normalized = fmt.strip().lower()
    if normalized == "json":
        return json.dumps([r.to_dict() for r in rules], indent=2)
    if normalized == "markdown":
        lines = [
            "## pipeward Rules",
            "",
            "| Rule | Severity | Category | Title |",
            "| --- | --- | --- | --- |",
        ]
        for r in rules:
            lines.append(
                f"| `{r.rule_id}` | `{r.default_severity.value.upper()}` | "
                f"{r.category} | {r.title} |"
            )
        return "\n".join(lines)
    if normalized == "terminal":
        lines = [f"{'RULE':<7} {'SEVERITY':<9} {'CATEGORY':<16} TITLE", "-" * 80]
        for r in rules:
            lines.append(
                f"{r.rule_id:<7} {r.default_severity.value.upper():<9} {r.category:<16} {r.title}"
            )
        return "\n".join(lines)
    raise ValueError(f"Unsupported format: '{fmt}'")
