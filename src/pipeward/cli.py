"""Command-line interface for pipeward."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pipeward import __version__
from pipeward.analyzer import analyze_paths, load_config
from pipeward.models import Severity
from pipeward.reporters import format_rules, format_scan, format_summary
from pipeward.rules import all_rules
from pipeward.summary import summarize_paths


def _parse_csv_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _write_output(content: str, out_path: str | None) -> None:
    if out_path:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content + "\n", encoding="utf-8")
    else:
        print(content)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pipeward",
        description=(
            "Zero-execution GitHub Actions security, deprecation, permissions, "
            "and cost-hygiene linter."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pipeward {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    scan_p = subparsers.add_parser(
        "scan",
        help="Lint workflow files and composite actions.",
    )
    scan_p.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to scan (default: current directory).",
    )
    scan_p.add_argument(
        "--format",
        choices=["terminal", "json", "markdown", "sarif", "html"],
        default="terminal",
        help="Output report format (default: terminal).",
    )
    scan_p.add_argument(
        "--out",
        help="Write report output to the given file path instead of stdout.",
    )
    scan_p.add_argument(
        "--ignore",
        help="Comma-separated rule IDs to ignore (e.g., PW003,PW008).",
    )
    scan_p.add_argument(
        "--allow-actions",
        help="Comma-separated action glob allowlist exempt from PW003 (e.g., actions/*).",
    )
    scan_p.add_argument(
        "--strict-pinning",
        action="store_true",
        help="Require SHA pinning for all external actions and docker tags.",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=["info", "warning", "error", "critical"],
        default=None,
        help="Exit with code 1 if any finding is at or above this severity (default: error).",
    )
    scan_p.add_argument(
        "--min-severity",
        choices=["info", "warning", "error", "critical"],
        default=None,
        help="Hide findings below this severity level (default: info).",
    )
    scan_p.add_argument(
        "--config",
        help="Path to an explicit .pipeward.json configuration file.",
    )
    scan_p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )

    # summary
    summary_p = subparsers.add_parser(
        "summary",
        help="Summarize workflow triggers, runners, matrix fan-out, pinning rate, and grades.",
    )
    summary_p.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to inspect (default: current directory).",
    )
    summary_p.add_argument(
        "--format",
        choices=["terminal", "json", "markdown"],
        default="terminal",
        help="Output format (default: terminal).",
    )
    summary_p.add_argument(
        "--out",
        help="Write summary output to the given file path instead of stdout.",
    )
    summary_p.add_argument(
        "--config",
        help="Path to an explicit .pipeward.json configuration file.",
    )

    # rules
    rules_p = subparsers.add_parser(
        "rules",
        help="List all built-in lint rules (PW001-PW015).",
    )
    rules_p.add_argument(
        "--format",
        choices=["terminal", "json", "markdown"],
        default="terminal",
        help="Output format (default: terminal).",
    )
    rules_p.add_argument(
        "--out",
        help="Write rules output to the given file path instead of stdout.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        rendered = format_rules(all_rules(), args.format)
        _write_output(rendered, args.out)
        return 0

    start_dir = Path(args.paths[0]) if args.paths else Path(".")
    cfg = load_config(start_dir=start_dir, explicit_path=args.config)

    if args.command == "summary":
        report = summarize_paths(args.paths, cfg)
        rendered = format_summary(report, args.format)
        _write_output(rendered, args.out)
        return 0

    # scan
    if args.ignore:
        cfg.ignore_rules.update(r.upper() for r in _parse_csv_list(args.ignore))
    if args.allow_actions:
        cfg.allow_actions.update(_parse_csv_list(args.allow_actions))
    if args.strict_pinning:
        cfg.strict_pinning = True
    if args.fail_on is not None:
        cfg.fail_on = Severity.parse(args.fail_on)
    if args.min_severity is not None:
        cfg.min_severity = Severity.parse(args.min_severity)

    result = analyze_paths(args.paths, cfg)
    if result.errors:
        for err in result.errors:
            print(f"pipeward error: {err}", file=sys.stderr)

    color = False if args.no_color else None
    rendered = format_scan(result, args.format, color=color)
    _write_output(rendered, args.out)

    if result.errors or result.should_fail(cfg.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
