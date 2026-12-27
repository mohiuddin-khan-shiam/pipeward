"""Workflow inventory, runner cost multiplier, pinning rate, and grading."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path
from typing import Any

from pipeward.analyzer import analyze_workflow, is_sha_pinned, split_action_ref
from pipeward.loader import discover_workflow_files, load_workflow
from pipeward.models import (
    Config,
    Finding,
    Severity,
    SummaryReport,
    WorkflowDocument,
    WorkflowSummary,
)

# Relative GitHub-hosted runner billing multipliers (Linux=1x baseline).
_RUNNER_COST_MULTIPLIERS: tuple[tuple[str, float], ...] = (
    ("macos", 10.0),
    ("windows", 2.0),
    ("ubuntu", 1.0),
    ("self-hosted", 0.0),
)

_GRADE_PENALTIES: dict[Severity, int] = {
    Severity.CRITICAL: 35,
    Severity.ERROR: 20,
    Severity.WARNING: 8,
    Severity.INFO: 1,
}


def _normalize_runner_list(runs_on: Any) -> list[str]:
    if isinstance(runs_on, str):
        return [runs_on.strip()]
    if isinstance(runs_on, list):
        return [str(item).strip() for item in runs_on if str(item).strip()]
    if isinstance(runs_on, dict):
        labels = runs_on.get("labels")
        return _normalize_runner_list(labels)
    return []


def _classify_runner_os(runner: str) -> str:
    lower = runner.lower()
    if "macos" in lower:
        return "macos"
    if "windows" in lower:
        return "windows"
    if "ubuntu" in lower or "linux" in lower:
        return "ubuntu"
    if "self-hosted" in lower:
        return "self-hosted"
    return runner


def _runner_cost_factor(runner: str) -> float:
    lower = runner.lower()
    for needle, factor in _RUNNER_COST_MULTIPLIERS:
        if needle in lower:
            return factor
    return 1.0


def _matrix_fan_out(job: dict[str, Any]) -> tuple[int, list[str]]:
    """Compute matrix combination count and any matrix-supplied runner OS values."""
    strategy = job.get("strategy")
    if not isinstance(strategy, dict):
        return 1, []
    matrix = strategy.get("matrix")
    if not isinstance(matrix, dict):
        return 1, []

    combos = 1
    matrix_runners: list[str] = []
    for key, values in matrix.items():
        if key in {"include", "exclude"}:
            continue
        if isinstance(values, list) and values:
            combos *= len(values)
            if key.lower() in {"os", "runner", "runs_on", "runs-on"}:
                matrix_runners.extend(str(v) for v in values)

    excludes = matrix.get("exclude")
    if isinstance(excludes, list):
        combos = max(1, combos - len(excludes))

    includes = matrix.get("include")
    if isinstance(includes, list):
        # Include entries that add extra combinations beyond existing axes.
        extra = 0
        for inc in includes:
            if isinstance(inc, dict) and not all(k in matrix for k in inc):
                extra += 1
        combos += extra

    return max(1, combos), matrix_runners


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def _compute_grade(findings: list[Finding]) -> tuple[str, list[str]]:
    score = 100
    deductions: list[str] = []
    counts = Counter(f.severity for f in findings)
    for sev in (Severity.CRITICAL, Severity.ERROR, Severity.WARNING, Severity.INFO):
        cnt = counts.get(sev, 0)
        if cnt:
            penalty = cnt * _GRADE_PENALTIES[sev]
            score -= penalty
            deductions.append(f"-{penalty} ({cnt} {sev.value})")
    score = max(0, score)
    return _score_to_grade(score), deductions


def summarize_workflow(doc: WorkflowDocument, config: Config | None = None) -> WorkflowSummary:
    """Compute inventory metrics, cost multiplier, and security grade for a workflow."""
    findings, _ = analyze_workflow(doc, config)
    finding_counts = {sev.value: 0 for sev in Severity}
    for finding in findings:
        finding_counts[finding.severity.value] += 1

    name = str(doc.data.get("name") or doc.path.stem)
    runners_seen: list[str] = []
    total_matrix_combos = 0
    total_cost_mult = 0.0
    step_count = 0
    unique_actions: set[str] = set()
    total_action_uses = 0
    pinned_action_uses = 0

    def record_step(step: dict[str, Any]) -> None:
        nonlocal step_count, total_action_uses, pinned_action_uses
        step_count += 1
        uses_val = step.get("uses")
        if isinstance(uses_val, str) and uses_val.strip():
            parsed = split_action_ref(uses_val.strip())
            if parsed is not None:
                action_name, ref = parsed
                unique_actions.add(action_name)
                total_action_uses += 1
                if is_sha_pinned(ref):
                    pinned_action_uses += 1

    if doc.is_composite_action:
        runs = doc.data.get("runs")
        if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
            for step in runs["steps"]:
                if isinstance(step, dict):
                    record_step(step)
    else:
        for job in doc.jobs.values():
            raw_runners = _normalize_runner_list(job.get("runs-on"))
            combos, matrix_runners = _matrix_fan_out(job)
            total_matrix_combos += combos

            if any("matrix." in r for r in raw_runners) and matrix_runners:
                effective_runners = matrix_runners
                avg_factor = sum(_runner_cost_factor(r) for r in matrix_runners) / len(
                    matrix_runners
                )
                total_cost_mult += combos * avg_factor
            elif raw_runners:
                effective_runners = raw_runners
                max_factor = max(_runner_cost_factor(r) for r in raw_runners)
                total_cost_mult += combos * max_factor
            else:
                effective_runners = []
                total_cost_mult += float(combos)

            for r in effective_runners:
                classified = _classify_runner_os(r)
                if classified not in runners_seen:
                    runners_seen.append(classified)

            steps = job.get("steps")
            if isinstance(steps, list):
                for step in steps:
                    if isinstance(step, dict):
                        record_step(step)

    pinning_rate = (
        round((pinned_action_uses / total_action_uses) * 100.0, 1)
        if total_action_uses > 0
        else 100.0
    )
    grade, deductions = _compute_grade(findings)

    return WorkflowSummary(
        file=doc.display_path,
        name=name,
        is_composite_action=doc.is_composite_action,
        triggers=doc.triggers,
        job_count=len(doc.jobs),
        step_count=step_count,
        runners=runners_seen,
        matrix_combinations=total_matrix_combos,
        unique_actions=sorted(unique_actions),
        pinned_actions=pinned_action_uses,
        total_external_action_uses=total_action_uses,
        pinning_rate_pct=pinning_rate,
        estimated_cost_multiplier=round(total_cost_mult, 2),
        security_grade=grade,
        finding_counts=finding_counts,
        deductions=deductions,
    )


def summarize_paths(
    paths: list[Path | str] | None = None, config: Config | None = None
) -> SummaryReport:
    """Summarize all discovered workflows across ``paths``."""
    files = discover_workflow_files(paths)
    summaries: list[WorkflowSummary] = []
    all_findings: list[Finding] = []
    unique_actions: set[str] = set()
    total_uses = 0
    pinned_uses = 0
    runner_counter: Counter[str] = Counter()
    trigger_counter: Counter[str] = Counter()
    total_cost = 0.0

    for file_path in files:
        doc = load_workflow(file_path)
        wf_findings, _ = analyze_workflow(doc, config)
        all_findings.extend(wf_findings)
        summary = summarize_workflow(doc, config)
        summaries.append(summary)
        unique_actions.update(summary.unique_actions)
        total_uses += summary.total_external_action_uses
        pinned_uses += summary.pinned_actions
        total_cost += summary.estimated_cost_multiplier
        for runner in summary.runners:
            runner_counter[runner] += 1
        for trigger in summary.triggers:
            trigger_counter[trigger] += 1

    overall_pinning = round((pinned_uses / total_uses) * 100.0, 1) if total_uses > 0 else 100.0
    if summaries:
        avg_score = round(
            sum(_grade_to_numeric(w.security_grade) for w in summaries) / len(summaries)
        )
        # Ensure overall grade cannot exceed worst critical-impact reality silently
        if any(f.severity is Severity.CRITICAL for f in all_findings):
            avg_score = min(avg_score, 69)
        overall_grade = _score_to_grade(math.floor(avg_score))
    else:
        overall_grade = "A"

    return SummaryReport(
        workflows=summaries,
        total_workflows=len(summaries),
        unique_external_actions=sorted(unique_actions),
        total_external_action_uses=total_uses,
        pinned_external_action_uses=pinned_uses,
        overall_pinning_rate_pct=overall_pinning,
        runner_os_breakdown=dict(sorted(runner_counter.items())),
        trigger_breakdown=dict(sorted(trigger_counter.items())),
        total_estimated_cost_multiplier=round(total_cost, 2),
        overall_security_grade=overall_grade,
    )


def _grade_to_numeric(grade: str) -> int:
    return {"A": 95, "B": 84, "C": 74, "D": 62, "F": 35}.get(grade, 50)
