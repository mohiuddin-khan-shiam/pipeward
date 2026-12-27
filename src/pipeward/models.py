"""Core data models for pipeward."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    """Normalized finding severity ordered from lowest to highest."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.ERROR, Severity.CRITICAL):
            return "error"
        if self is Severity.WARNING:
            return "warning"
        return "note"

    @classmethod
    def parse(cls, value: str) -> Severity:
        normalized = value.strip().lower()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(s.value for s in cls)
            raise ValueError(f"Invalid severity '{value}'. Expected one of: {valid}") from exc

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.WARNING: 1,
    Severity.ERROR: 2,
    Severity.CRITICAL: 3,
}


@dataclass(frozen=True)
class InlineIgnore:
    """A parsed ``# pipeward: ignore=...`` directive found on a source line."""

    line: int
    raw_directive: str
    rule_ids: frozenset[str]
    ignore_all: bool = False
    malformed: bool = False
    unknown_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class RuleDefinition:
    """Static metadata describing a pipeward lint rule."""

    rule_id: str
    title: str
    default_severity: Severity
    category: str
    description: str
    remediation: str
    cwe: str | None = None
    doc_url: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.rule_id,
            "title": self.title,
            "severity": self.default_severity.value,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "doc_url": self.doc_url,
        }


@dataclass(frozen=True)
class Finding:
    """A single lint finding emitted by an analyzer rule."""

    rule_id: str
    severity: Severity
    message: str
    file: str
    line: int = 1
    column: int = 1
    snippet: str | None = None
    remediation: str | None = None
    job: str | None = None
    step: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "column": self.column,
        }
        if self.job is not None:
            data["job"] = self.job
        if self.step is not None:
            data["step"] = self.step
        if self.snippet is not None:
            data["snippet"] = self.snippet
        if self.remediation is not None:
            data["remediation"] = self.remediation
        return data


@dataclass
class WorkflowDocument:
    """Parsed GitHub Actions workflow or composite action with line metadata."""

    path: Path
    raw_text: str
    lines: list[str]
    data: dict[str, Any]
    key_lines: dict[tuple[str | int, ...], int]
    value_lines: dict[tuple[str | int, ...], int]
    inline_ignores: list[InlineIgnore] = field(default_factory=list)
    is_composite_action: bool = False
    parse_error: str | None = None

    @property
    def display_path(self) -> str:
        return self.path.as_posix()

    def line_for_key(self, path: tuple[str | int, ...], default: int = 1) -> int:
        return self.key_lines.get(path, self.value_lines.get(path, default))

    def line_for_value(self, path: tuple[str | int, ...], default: int = 1) -> int:
        return self.value_lines.get(path, self.key_lines.get(path, default))

    def get_line_text(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1]
        return ""

    def find_substring_line(self, start_line: int, needle: str, max_lines: int = 200) -> int:
        """Locate the first line at or after ``start_line`` containing ``needle``."""
        start_idx = max(0, start_line - 1)
        end_idx = min(len(self.lines), start_idx + max_lines)
        for idx in range(start_idx, end_idx):
            if needle in self.lines[idx]:
                return idx + 1
        return start_line

    @property
    def triggers(self) -> list[str]:
        """Return normalized list of top-level workflow trigger names."""
        on_section = self.data.get("on")
        if isinstance(on_section, str):
            return [on_section]
        if isinstance(on_section, list):
            return [str(item) for item in on_section]
        if isinstance(on_section, dict):
            return [str(key) for key in on_section]
        return []

    @property
    def jobs(self) -> dict[str, dict[str, Any]]:
        """Return workflow jobs dict (empty for composite actions)."""
        raw_jobs = self.data.get("jobs")
        if not isinstance(raw_jobs, dict):
            return {}
        return {str(k): v for k, v in raw_jobs.items() if isinstance(v, dict)}


@dataclass
class Config:
    """Configuration options controlling pipeward scanning behavior."""

    ignore_rules: set[str] = field(default_factory=set)
    allow_actions: set[str] = field(default_factory=set)
    strict_pinning: bool = False
    fail_on: Severity = Severity.ERROR
    min_severity: Severity = Severity.INFO


@dataclass
class ScanResult:
    """Aggregated findings and metadata across one or more scanned files."""

    files_scanned: list[str]
    findings: list[Finding]
    suppressed_count: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: f.severity.rank).severity

    def should_fail(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "suppressed_count": self.suppressed_count,
            "counts": self.counts_by_severity,
            "errors": self.errors,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ActionUsage:
    """Summary entry for an external action reference."""

    action: str
    ref: str
    pinned: bool
    file: str
    line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "ref": self.ref,
            "pinned": self.pinned,
            "file": self.file,
            "line": self.line,
        }


@dataclass
class WorkflowSummary:
    """Inventory and cost/security summary for a single workflow or action."""

    file: str
    name: str
    is_composite_action: bool
    triggers: list[str]
    job_count: int
    step_count: int
    runners: list[str]
    matrix_combinations: int
    unique_actions: list[str]
    pinned_actions: int
    total_external_action_uses: int
    pinning_rate_pct: float
    estimated_cost_multiplier: float
    security_grade: str
    finding_counts: dict[str, int]
    deductions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "name": self.name,
            "is_composite_action": self.is_composite_action,
            "triggers": self.triggers,
            "job_count": self.job_count,
            "step_count": self.step_count,
            "runners": self.runners,
            "matrix_combinations": self.matrix_combinations,
            "unique_actions": self.unique_actions,
            "pinned_actions": self.pinned_actions,
            "total_external_action_uses": self.total_external_action_uses,
            "pinning_rate_pct": self.pinning_rate_pct,
            "estimated_cost_multiplier": self.estimated_cost_multiplier,
            "security_grade": self.security_grade,
            "finding_counts": self.finding_counts,
            "deductions": self.deductions,
        }


@dataclass
class SummaryReport:
    """Aggregated inventory summary across scanned workflows."""

    workflows: list[WorkflowSummary]
    total_workflows: int
    unique_external_actions: list[str]
    total_external_action_uses: int
    pinned_external_action_uses: int
    overall_pinning_rate_pct: float
    runner_os_breakdown: dict[str, int]
    trigger_breakdown: dict[str, int]
    total_estimated_cost_multiplier: float
    overall_security_grade: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_workflows": self.total_workflows,
            "unique_external_actions": self.unique_external_actions,
            "total_external_action_uses": self.total_external_action_uses,
            "pinned_external_action_uses": self.pinned_external_action_uses,
            "overall_pinning_rate_pct": self.overall_pinning_rate_pct,
            "runner_os_breakdown": self.runner_os_breakdown,
            "trigger_breakdown": self.trigger_breakdown,
            "total_estimated_cost_multiplier": self.total_estimated_cost_multiplier,
            "overall_security_grade": self.overall_security_grade,
            "workflows": [w.to_dict() for w in self.workflows],
        }
