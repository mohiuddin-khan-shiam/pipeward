"""Static analysis rule engine implementing PW001 through PW015."""

from __future__ import annotations

import fnmatch
import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from pipeward.loader import discover_workflow_files, load_workflow
from pipeward.models import Config, Finding, InlineIgnore, ScanResult, Severity, WorkflowDocument
from pipeward.rules import RULES

# ---------------------------------------------------------------------------
# Pattern registries
# ---------------------------------------------------------------------------

_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

# PW001: Untrusted event/context fields inside `run:` shell commands.
_UNTRUSTED_EXPR_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgithub\.event\.issue\.(?:title|body)\b"),
    re.compile(r"\bgithub\.event\.pull_request\.(?:title|body)\b"),
    re.compile(
        r"\bgithub\.event\.pull_request\.head\.(?:ref|label|repo\.full_name|repo\.default_branch)\b"
    ),
    re.compile(r"\bgithub\.event\.comment\.body\b"),
    re.compile(r"\bgithub\.event\.review\.body\b"),
    re.compile(r"\bgithub\.event\.review_comment\.body\b"),
    re.compile(r"\bgithub\.event\.discussion\.(?:title|body)\b"),
    re.compile(r"\bgithub\.event\.pages(?:\.\*|\[\d+\]|\.\d+)?\.page_name\b"),
    re.compile(
        r"\bgithub\.event\.commits(?:\.\*|\[\d+\]|\.\d+)?\.(?:message|author\.(?:name|email))\b"
    ),
    re.compile(r"\bgithub\.event\.head_commit\.(?:message|author\.(?:name|email))\b"),
    re.compile(
        r"\bgithub\.event\.workflow_run\.(?:head_branch|display_title|head_commit\.message)\b"
    ),
    re.compile(r"\bgithub\.event\.release\.(?:name|body)\b"),
    re.compile(r"\bgithub\.event\.inputs\.[A-Za-z0-9_-]+\b"),
    re.compile(r"\bgithub\.head_ref\b"),
)

# PW002: Untrusted PR head references passed to actions/checkout under pull_request_target.
_UNTRUSTED_CHECKOUT_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/\S+",
    re.IGNORECASE,
)

# PW004: Deprecated action versions (warning: Node 16 / EOL major; info: Node 20 advisory).
_DEPRECATED_WARNING_MAX_MAJOR: dict[str, tuple[int, str]] = {
    "actions/checkout": (3, "Node.js 16 / deprecated major version"),
    "actions/setup-python": (4, "older major version / Node.js 16 EOL"),
    "actions/setup-node": (3, "Node.js 16 / deprecated major version"),
    "actions/upload-artifact": (3, "deprecated v3 artifact protocol"),
    "actions/download-artifact": (3, "deprecated v3 artifact protocol"),
    "actions/cache": (3, "deprecated v3 cache backend"),
    "actions/setup-go": (4, "deprecated major version"),
    "actions/setup-java": (3, "Node.js 16 / deprecated major version"),
    "github/codeql-action": (2, "deprecated CodeQL Action major version"),
}

_DEPRECATED_INFO_MAX_MAJOR: dict[str, tuple[int, str]] = {
    "actions/checkout": (4, "Node.js 20 runtime deprecation advisory (upgrade to v5+)"),
    "astral-sh/setup-uv": (5, "Node.js 20 / older major advisory (upgrade to v6+/latest)"),
    "actions/setup-python": (5, "Node.js 20 runtime deprecation advisory (upgrade to v6+)"),
    "actions/setup-node": (4, "Node.js 20 runtime deprecation advisory (upgrade to v5+)"),
    "actions/upload-artifact": (4, "Node.js 20 runtime deprecation advisory"),
    "actions/download-artifact": (4, "Node.js 20 runtime deprecation advisory"),
    "actions/cache": (4, "Node.js 20 runtime deprecation advisory"),
}

_MAJOR_VERSION_RE = re.compile(r"^v?(\d+)(?:\.\d+)*(?:-[A-Za-z0-9.]+)?$")
_TRAILING_COMMENT_VERSION_RE = re.compile(r"#\s*(?:tag\s*=\s*)?(v?\d+(?:\.\d+)*)\b")

# PW006: Triggers where write permissions are risky / excessive.
_READ_ONLY_TRIGGERS = {
    "pull_request",
    "pull_request_target",
    "issues",
    "issue_comment",
    "discussion",
    "discussion_comment",
    "fork",
    "watch",
    "star",
}
_WRITE_RISK_SCOPES = {
    "contents",
    "actions",
    "packages",
    "administration",
    "deployments",
    "security-events",
    "statuses",
    "repository-projects",
    "pages",
    "id-token",
    "pull-requests",
    "issues",
}

# PW009: Deprecated workflow commands inside `run:`.
_DEPRECATED_CMD_RE = re.compile(r"::(set-output|save-state|set-env|add-path)\b", re.IGNORECASE)

# PW010: Hardcoded credential / secret patterns.
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub classic token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("API secret key (sk-...)", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "Bearer token literal",
        re.compile(r"(?i)\bbearer\s+(?!\$|\{\{)[A-Za-z0-9._\-+/=]{16,}"),
    ),
    (
        "Private key header",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    ),
)

# PW013: Cron validation.
_CRON_MONTH_NAMES = {
    "JAN": 1,
    "FEB": 2,
    "MAR": 3,
    "APR": 4,
    "MAY": 5,
    "JUN": 6,
    "JUL": 7,
    "AUG": 8,
    "SEP": 9,
    "OCT": 10,
    "NOV": 11,
    "DEC": 12,
}
_CRON_DOW_NAMES = {"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6}
_CRON_FIELD_RANGES: tuple[tuple[str, int, int, dict[str, int]], ...] = (
    ("minute", 0, 59, {}),
    ("hour", 0, 23, {}),
    ("day-of-month", 1, 31, {}),
    ("month", 1, 12, _CRON_MONTH_NAMES),
    ("day-of-week", 0, 7, _CRON_DOW_NAMES),
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def load_config(
    start_dir: Path | str | None = None, explicit_path: Path | str | None = None
) -> Config:
    """Load configuration from ``.pipeward.json`` if present."""
    cfg = Config()
    config_file: Path | None = None
    if explicit_path is not None:
        candidate = Path(explicit_path)
        if candidate.is_file():
            config_file = candidate
    else:
        search = Path(start_dir) if start_dir else Path(".")
        if search.is_file():
            search = search.parent
        for directory in (search, *search.parents):
            candidate = directory / ".pipeward.json"
            if candidate.is_file():
                config_file = candidate
                break
            # Stop climbing if we hit filesystem root or .git parent
            if (directory / ".git").exists():
                break

    if config_file is None:
        return cfg

    try:
        raw = json.loads(config_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return cfg

    if not isinstance(raw, dict):
        return cfg

    ignore_val = raw.get("ignore", [])
    if isinstance(ignore_val, list):
        cfg.ignore_rules.update(
            str(item).strip().upper() for item in ignore_val if str(item).strip()
        )

    allow_val = raw.get("allow_actions", [])
    if isinstance(allow_val, list):
        cfg.allow_actions.update(str(item).strip() for item in allow_val if str(item).strip())

    if isinstance(raw.get("strict_pinning"), bool):
        cfg.strict_pinning = raw["strict_pinning"]

    if isinstance(raw.get("fail_on"), str):
        cfg.fail_on = Severity.parse(raw["fail_on"])

    if isinstance(raw.get("min_severity"), str):
        cfg.min_severity = Severity.parse(raw["min_severity"])

    return cfg


def is_sha_pinned(ref: str) -> bool:
    """Return True if ``ref`` is a full 40-character hexadecimal Git commit SHA."""
    return bool(_SHA_RE.match(ref.strip()))


def split_action_ref(uses: str) -> tuple[str, str] | None:
    """Split ``owner/repo[/path]@ref`` into ``(action_name, ref)``; None for local/docker."""
    cleaned = uses.strip()
    if cleaned.startswith("./") or cleaned.startswith("docker://"):
        return None
    if "@" not in cleaned:
        return None
    action, ref = cleaned.rsplit("@", 1)
    if not action or not ref:
        return None
    return action, ref


def _base_action_name(action: str) -> str:
    parts = action.split("/")
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}".lower()
    return action.lower()


def _is_action_allowlisted(action: str, allow_actions: set[str]) -> bool:
    lower_action = action.lower()
    return any(fnmatch.fnmatch(lower_action, pattern.lower()) for pattern in allow_actions)


def _extract_major_version(ref: str, line_text: str) -> int | None:
    match = _MAJOR_VERSION_RE.match(ref.strip())
    if match:
        return int(match.group(1))
    if is_sha_pinned(ref):
        comment_match = _TRAILING_COMMENT_VERSION_RE.search(line_text)
        if comment_match:
            ver_match = _MAJOR_VERSION_RE.match(comment_match.group(1))
            if ver_match:
                return int(ver_match.group(1))
    return None


def _runs_on_includes_self_hosted(runs_on: Any) -> bool:
    if isinstance(runs_on, str):
        return "self-hosted" in runs_on.lower()
    if isinstance(runs_on, list):
        return any("self-hosted" in str(item).lower() for item in runs_on)
    if isinstance(runs_on, dict):
        labels = runs_on.get("labels")
        return _runs_on_includes_self_hosted(labels)
    return False


def _validate_cron_value(
    token: str,
    low: int,
    high: int,
    names: dict[str, int],
) -> bool:
    val = token.upper()
    if val in names:
        num = names[val]
        return low <= num <= high
    if not val.isdigit():
        return False
    num = int(val)
    return low <= num <= high


def _validate_cron_field(field: str, low: int, high: int, names: dict[str, int]) -> bool:
    parts = field.split(",")
    for part in parts:
        if not part:
            return False
        step_parts = part.split("/")
        if len(step_parts) > 2:
            return False
        base = step_parts[0]
        if len(step_parts) == 2:
            step_str = step_parts[1]
            if not step_str.isdigit() or int(step_str) <= 0:
                return False
        if base == "*":
            continue
        if "-" in base:
            bounds = base.split("-")
            if len(bounds) != 2:
                return False
            if not (
                _validate_cron_value(bounds[0], low, high, names)
                and _validate_cron_value(bounds[1], low, high, names)
            ):
                return False
        elif not _validate_cron_value(base, low, high, names):
            return False
    return True


def _check_cron(expr: str) -> tuple[bool, str | None, bool]:
    """Validate cron expression. Returns ``(is_valid, error_msg, is_round_minute)``."""
    fields = expr.strip().split()
    if len(fields) != 5:
        return False, f"expected 5 fields, got {len(fields)}", False
    for idx, (label, low, high, names) in enumerate(_CRON_FIELD_RANGES):
        if not _validate_cron_field(fields[idx], low, high, names):
            return False, f"invalid {label} field '{fields[idx]}'", False
    minute_field = fields[0]
    is_round = minute_field == "0"
    return True, None, is_round


def _iter_steps(
    doc: WorkflowDocument,
) -> list[tuple[str | None, int, dict[str, Any], tuple[str | int, ...]]]:
    """Yield ``(job_id, step_idx, step_dict, ast_path)`` for workflows and composite actions."""
    items: list[tuple[str | None, int, dict[str, Any], tuple[str | int, ...]]] = []
    if doc.is_composite_action:
        runs = doc.data.get("runs")
        if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
            for idx, step in enumerate(runs["steps"]):
                if isinstance(step, dict):
                    items.append((None, idx, step, ("runs", "steps", idx)))
        return items

    for job_id, job in doc.jobs.items():
        steps = job.get("steps")
        if isinstance(steps, list):
            for idx, step in enumerate(steps):
                if isinstance(step, dict):
                    items.append((job_id, idx, step, ("jobs", job_id, "steps", idx)))
    return items


def _make_finding(
    doc: WorkflowDocument,
    rule_id: str,
    message: str,
    line: int,
    *,
    severity: Severity | None = None,
    job: str | None = None,
    step: str | None = None,
    snippet: str | None = None,
) -> Finding:
    rule = RULES[rule_id]
    actual_severity = severity if severity is not None else rule.default_severity
    actual_snippet = snippet if snippet is not None else doc.get_line_text(line).strip() or None
    return Finding(
        rule_id=rule_id,
        severity=actual_severity,
        message=message,
        file=doc.display_path,
        line=max(1, line),
        column=1,
        snippet=actual_snippet,
        remediation=rule.remediation,
        job=job,
        step=step,
    )


def _target_lines_for_ignore(doc: WorkflowDocument, ignore: InlineIgnore) -> set[int]:
    """Determine which source line numbers an inline ignore directive applies to."""
    line_text = doc.get_line_text(ignore.line).lstrip()
    if line_text.startswith("#"):
        # Standalone comment line: apply to the next non-blank, non-comment line.
        for candidate in range(ignore.line + 1, len(doc.lines) + 1):
            stripped = doc.lines[candidate - 1].strip()
            if stripped and not stripped.startswith("#"):
                return {candidate}
        return set()
    return {ignore.line}


def _step_label(step: dict[str, Any], idx: int) -> str:
    name = step.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    uses = step.get("uses")
    if isinstance(uses, str) and uses.strip():
        return uses.strip()
    return f"step #{idx + 1}"


# ---------------------------------------------------------------------------
# Rule checkers
# ---------------------------------------------------------------------------


def _check_env_secrets(
    doc: WorkflowDocument,
    env_dict: Any,
    env_path: tuple[str | int, ...],
    findings: list[Finding],
    *,
    job_id: str | None = None,
    step_name: str | None = None,
) -> None:
    if not isinstance(env_dict, dict):
        return
    for key, value in env_dict.items():
        if not isinstance(value, str):
            continue
        # Skip expressions like ${{ secrets.TOKEN }}
        stripped = _EXPR_RE.sub("", value) if "${{" in value else value
        for label, pattern in _SECRET_PATTERNS:
            if pattern.search(stripped):
                line = doc.line_for_value((*env_path, str(key)), doc.line_for_key(env_path))
                findings.append(
                    _make_finding(
                        doc,
                        "PW010",
                        f"Hardcoded {label} detected in env key '{key}'.",
                        line,
                        job=job_id,
                        step=step_name,
                        snippet=f"{key}: <redacted>",
                    )
                )
                break


def _check_permissions_block(
    doc: WorkflowDocument,
    perms: Any,
    perm_path: tuple[str | int, ...],
    triggers: set[str],
    findings: list[Finding],
    *,
    job_id: str | None = None,
) -> None:
    line = doc.line_for_key(perm_path)
    scope_label = f"job '{job_id}'" if job_id else "workflow"
    if isinstance(perms, str):
        if perms.strip().lower() == "write-all":
            findings.append(
                _make_finding(
                    doc,
                    "PW006",
                    f"{scope_label.capitalize()} grants 'permissions: write-all'.",
                    line,
                    job=job_id,
                )
            )
        return

    if isinstance(perms, dict):
        untrusted_triggers = sorted(triggers & _READ_ONLY_TRIGGERS)
        for perm_key, perm_val in perms.items():
            key_str = str(perm_key).lower()
            val_str = str(perm_val).strip().lower()
            if val_str != "write":
                continue
            if untrusted_triggers and key_str in _WRITE_RISK_SCOPES:
                perm_line = doc.line_for_key((*perm_path, str(perm_key)), line)
                trig_list = ", ".join(untrusted_triggers)
                findings.append(
                    _make_finding(
                        doc,
                        "PW006",
                        (
                            f"{scope_label.capitalize()} grants '{perm_key}: write' on "
                            f"trigger(s) [{trig_list}]."
                        ),
                        perm_line,
                        job=job_id,
                    )
                )


def _check_unreferenced_env_keys(doc: WorkflowDocument, findings: list[Finding]) -> None:
    top_env = doc.data.get("env")
    if not isinstance(top_env, dict) or not top_env:
        return
    # Remove the top-level env block lines when searching for references.
    env_start = doc.line_for_key(("env",), 1)
    env_keys = list(top_env.keys())
    env_lines: set[int] = set()
    for key in env_keys:
        k_line = doc.line_for_key(("env", str(key)), env_start)
        env_lines.add(k_line)
    # Include the env: header line itself.
    env_lines.add(env_start)
    search_text = "\n".join(
        line for idx, line in enumerate(doc.lines, start=1) if idx not in env_lines
    )

    for key in env_keys:
        key_str = str(key)
        ref_patterns = (
            rf"\${re.escape(key_str)}\b",
            rf"\$\{{{re.escape(key_str)}\}}",
            rf"\$env:{re.escape(key_str)}\b",
            rf"%{re.escape(key_str)}%",
            rf"\benv\.{re.escape(key_str)}\b",
            rf"\benv\[['\"]{re.escape(key_str)}['\"]\]",
        )
        if not any(re.search(pat, search_text) for pat in ref_patterns):
            key_line = doc.line_for_key(("env", key_str), env_start)
            findings.append(
                _make_finding(
                    doc,
                    "PW015",
                    f"Top-level workflow env key '{key_str}' appears unreferenced.",
                    key_line,
                )
            )


def _check_duplicate_steps(doc: WorkflowDocument, findings: list[Finding]) -> None:
    seen_steps: dict[str, list[tuple[str | None, str, int]]] = defaultdict(list)
    for job_id, idx, step, step_path in _iter_steps(doc):
        label = _step_label(step, idx)
        if "uses" in step and isinstance(step["uses"], str):
            fingerprint_obj: dict[str, Any] = {
                "uses": step["uses"].strip(),
                "with": step.get("with"),
            }
            desc = f"action step '{step['uses'].strip()}'"
        elif "run" in step and isinstance(step["run"], str):
            normalized_run = "\n".join(
                line.strip() for line in step["run"].splitlines() if line.strip()
            )
            if len(normalized_run) < 20:
                continue
            fingerprint_obj = {"run": normalized_run}
            desc = f"run step '{label}'"
        else:
            continue

        fp = json.dumps(fingerprint_obj, sort_keys=True, default=str)
        line = doc.line_for_key(step_path)
        seen_steps[fp].append((job_id, desc, line))

    for occurrences in seen_steps.values():
        if len(occurrences) < 2:
            continue
        first_job, desc, _ = occurrences[0]
        for dup_job, _, dup_line in occurrences[1:]:
            if first_job and dup_job and first_job != dup_job:
                where = f"also in job '{first_job}'"
            else:
                where = "repeated in this workflow"
            findings.append(
                _make_finding(
                    doc,
                    "PW015",
                    f"Duplicated {desc} ({where}); consider extracting a reusable step/action.",
                    dup_line,
                    job=dup_job,
                )
            )


def _effective_contents_read_only(doc: WorkflowDocument, job: dict[str, Any]) -> bool:
    """Return True if a job does not explicitly grant ``contents: write``."""
    perms = job.get("permissions", doc.data.get("permissions"))
    if isinstance(perms, str):
        return perms.strip().lower() == "read-all"
    if isinstance(perms, dict):
        return str(perms.get("contents", "none")).strip().lower() != "write"
    # Unspecified permissions: default cautious assumption when checking PR triggers.
    return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def analyze_workflow(
    doc: WorkflowDocument, config: Config | None = None
) -> tuple[list[Finding], int]:
    """Analyze a single ``WorkflowDocument`` and return ``(findings, suppressed_count)``."""
    cfg = config or Config()
    if doc.parse_error:
        return [
            Finding(
                rule_id="PARSE",
                severity=Severity.ERROR,
                message=f"Failed to parse YAML: {doc.parse_error}",
                file=doc.display_path,
                line=1,
                column=1,
            )
        ], 0

    raw_findings: list[Finding] = []
    triggers = set(doc.triggers)
    has_pr_target = "pull_request_target" in triggers
    has_pr = "pull_request" in triggers
    has_pr_or_target = has_pr or has_pr_target

    # Top-level secrets in workflow env (PW010)
    _check_env_secrets(doc, doc.data.get("env"), ("env",), raw_findings)

    # Workflow-level checks (skipped for composite action.yml)
    if not doc.is_composite_action:
        # PW005 / PW006: Permissions
        has_top_perms = "permissions" in doc.data
        if has_top_perms:
            _check_permissions_block(
                doc, doc.data["permissions"], ("permissions",), triggers, raw_findings
            )
        else:
            jobs_missing_perms = [
                jid for jid, jdata in doc.jobs.items() if "permissions" not in jdata
            ]
            if jobs_missing_perms or not doc.jobs:
                on_line = doc.line_for_key(("on",), 1)
                raw_findings.append(
                    _make_finding(
                        doc,
                        "PW005",
                        (
                            "Workflow omits an explicit `permissions:` block; GITHUB_TOKEN may "
                            "inherit overly broad repository defaults."
                        ),
                        on_line,
                    )
                )

        # PW008: Concurrency cancellation on push/pull_request workflows
        if ("push" in triggers or "pull_request" in triggers) and "concurrency" not in doc.data:
            raw_findings.append(
                _make_finding(
                    doc,
                    "PW008",
                    (
                        "Workflow triggered by `push`/`pull_request` lacks a `concurrency:` "
                        "cancellation group to abort superseded runs."
                    ),
                    doc.line_for_key(("on",), 1),
                )
            )

        # PW013: Schedule cron validation and round-minute congestion hint
        on_section = doc.data.get("on")
        if isinstance(on_section, dict) and isinstance(on_section.get("schedule"), list):
            for idx, entry in enumerate(on_section["schedule"]):
                if not isinstance(entry, dict) or "cron" not in entry:
                    continue
                cron_expr = str(entry["cron"])
                cron_line = doc.line_for_value(("on", "schedule", idx, "cron"))
                valid, err_msg, is_round = _check_cron(cron_expr)
                if not valid:
                    raw_findings.append(
                        _make_finding(
                            doc,
                            "PW013",
                            f"Invalid cron expression '{cron_expr}': {err_msg}.",
                            cron_line,
                        )
                    )
                elif is_round:
                    raw_findings.append(
                        _make_finding(
                            doc,
                            "PW013",
                            (
                                f"Cron schedule '{cron_expr}' triggers at minute 0; consider an "
                                "off-peak minute (e.g., '41 ...') to avoid queue congestion."
                            ),
                            cron_line,
                        )
                    )

        # Job-level checks
        for job_id, job in doc.jobs.items():
            job_line = doc.line_for_key(("jobs", job_id))
            _check_env_secrets(
                doc, job.get("env"), ("jobs", job_id, "env"), raw_findings, job_id=job_id
            )

            if "permissions" in job:
                _check_permissions_block(
                    doc,
                    job["permissions"],
                    ("jobs", job_id, "permissions"),
                    triggers,
                    raw_findings,
                    job_id=job_id,
                )

            is_reusable_caller = isinstance(job.get("uses"), str)
            if not is_reusable_caller and "timeout-minutes" not in job:
                raw_findings.append(
                    _make_finding(
                        doc,
                        "PW007",
                        (
                            f"Job '{job_id}' omits `timeout-minutes:` (defaults to 360 minutes, "
                            "risking runaway runner costs)."
                        ),
                        job_line,
                        job=job_id,
                    )
                )

            if has_pr_or_target and _runs_on_includes_self_hosted(job.get("runs-on")):
                runs_on_line = doc.line_for_key(("jobs", job_id, "runs-on"), job_line)
                raw_findings.append(
                    _make_finding(
                        doc,
                        "PW012",
                        (
                            f"Job '{job_id}' uses `self-hosted` runner on a "
                            "pull_request/pull_request_target workflow."
                        ),
                        runs_on_line,
                        job=job_id,
                    )
                )

        # PW015: Unreferenced env keys
        _check_unreferenced_env_keys(doc, raw_findings)

    # Step-level checks (both workflows and composite actions)
    for step_job_id, idx, step, step_path in _iter_steps(doc):
        label = _step_label(step, idx)
        _check_env_secrets(
            doc,
            step.get("env"),
            (*step_path, "env"),
            raw_findings,
            job_id=step_job_id,
            step_name=label,
        )

        # `uses:` checks: PW002, PW003, PW004, PW011
        uses_val = step.get("uses")
        if isinstance(uses_val, str) and uses_val.strip():
            uses_clean = uses_val.strip()
            uses_line = doc.line_for_value((*step_path, "uses"), doc.line_for_key(step_path))
            uses_line_text = doc.get_line_text(uses_line)

            # Docker pinning in strict mode (PW003)
            if uses_clean.startswith("docker://"):
                if cfg.strict_pinning and not _DOCKER_DIGEST_RE.search(uses_clean):
                    raw_findings.append(
                        _make_finding(
                            doc,
                            "PW003",
                            f"Docker action '{uses_clean}' is not pinned by @sha256 digest.",
                            uses_line,
                            job=step_job_id,
                            step=label,
                        )
                    )
            else:
                parsed_ref = split_action_ref(uses_clean)
                if parsed_ref is not None:
                    action_name, ref = parsed_ref
                    base_action = _base_action_name(action_name)

                    # PW003: Unpinned third-party action
                    allowlisted = not cfg.strict_pinning and _is_action_allowlisted(
                        action_name, cfg.allow_actions
                    )
                    if not is_sha_pinned(ref) and not allowlisted:
                        raw_findings.append(
                            _make_finding(
                                doc,
                                "PW003",
                                (
                                    f"Action '{action_name}@{ref}' is not pinned to a 40-character "
                                    "commit SHA."
                                ),
                                uses_line,
                                job=step_job_id,
                                step=label,
                            )
                        )

                    # PW004: Deprecated action major version / Node.js runtime
                    major = _extract_major_version(ref, uses_line_text)
                    if major is not None:
                        warn_entry = _DEPRECATED_WARNING_MAX_MAJOR.get(base_action)
                        info_entry = _DEPRECATED_INFO_MAX_MAJOR.get(base_action)
                        if warn_entry is not None and major <= warn_entry[0]:
                            raw_findings.append(
                                _make_finding(
                                    doc,
                                    "PW004",
                                    (
                                        f"Action '{base_action}' major v{major} is deprecated "
                                        f"({warn_entry[1]})."
                                    ),
                                    uses_line,
                                    severity=Severity.WARNING,
                                    job=step_job_id,
                                    step=label,
                                )
                            )
                        elif info_entry is not None and major <= info_entry[0]:
                            raw_findings.append(
                                _make_finding(
                                    doc,
                                    "PW004",
                                    (f"Action '{base_action}' major v{major}: {info_entry[1]}."),
                                    uses_line,
                                    severity=Severity.INFO,
                                    job=step_job_id,
                                    step=label,
                                )
                            )

                    # PW002 & PW011 on actions/checkout
                    if base_action == "actions/checkout":
                        raw_with = step.get("with")
                        with_block: dict[str, Any] = raw_with if isinstance(raw_with, dict) else {}
                        ref_arg = str(with_block.get("ref", ""))
                        if has_pr_target and ref_arg and _UNTRUSTED_CHECKOUT_REF_RE.search(ref_arg):
                            ref_line = doc.line_for_value((*step_path, "with", "ref"), uses_line)
                            raw_findings.append(
                                _make_finding(
                                    doc,
                                    "PW002",
                                    (
                                        "Workflow uses `pull_request_target` and checks out an "
                                        f"untrusted PR head ref ('{ref_arg}')."
                                    ),
                                    ref_line,
                                    job=step_job_id,
                                    step=label,
                                )
                            )

                        if not doc.is_composite_action and step_job_id is not None:
                            job_data = doc.jobs[step_job_id]
                            needs_no_persist = has_pr_or_target or _effective_contents_read_only(
                                doc, job_data
                            )
                            persist = with_block.get("persist-credentials")
                            if needs_no_persist and persist is not False:
                                raw_findings.append(
                                    _make_finding(
                                        doc,
                                        "PW011",
                                        (
                                            "`actions/checkout` does not set "
                                            "`persist-credentials: false` on a pull-request or "
                                            "read-only job."
                                        ),
                                        uses_line,
                                        job=step_job_id,
                                        step=label,
                                    )
                                )

        # `run:` checks: PW001, PW009, PW010
        run_val = step.get("run")
        if isinstance(run_val, str) and run_val:
            run_line = doc.line_for_value((*step_path, "run"), doc.line_for_key(step_path))

            # PW001: Untrusted expression interpolation in run:
            for expr_match in _EXPR_RE.finditer(run_val):
                expr_body = expr_match.group(1)
                for pat in _UNTRUSTED_EXPR_PATTERNS:
                    hit = pat.search(expr_body)
                    if hit:
                        hit_line = doc.find_substring_line(run_line, expr_match.group(0))
                        raw_findings.append(
                            _make_finding(
                                doc,
                                "PW001",
                                (
                                    f"Untrusted expression '${{{{ {hit.group(0)} }}}}' is "
                                    "interpolated directly inside a `run:` shell command."
                                ),
                                hit_line,
                                job=step_job_id,
                                step=label,
                            )
                        )
                        break

            # PW009: Deprecated workflow commands
            for cmd_match in _DEPRECATED_CMD_RE.finditer(run_val):
                cmd_text = cmd_match.group(0)
                cmd_line = doc.find_substring_line(run_line, cmd_text)
                raw_findings.append(
                    _make_finding(
                        doc,
                        "PW009",
                        f"Deprecated workflow command '{cmd_text}' used in `run:` step.",
                        cmd_line,
                        job=step_job_id,
                        step=label,
                    )
                )

            # PW010: Hardcoded secrets in run:
            sanitized_run = _EXPR_RE.sub("", run_val)
            for secret_label, secret_pat in _SECRET_PATTERNS:
                secret_match = secret_pat.search(sanitized_run)
                if secret_match:
                    secret_line = doc.find_substring_line(run_line, secret_match.group(0)[:12])
                    raw_findings.append(
                        _make_finding(
                            doc,
                            "PW010",
                            f"Hardcoded {secret_label} detected in `run:` step.",
                            secret_line,
                            job=step_job_id,
                            step=label,
                            snippet="<redacted>",
                        )
                    )

    # PW015: Duplicated step patterns
    _check_duplicate_steps(doc, raw_findings)

    # ------------------------------------------------------------------
    # Apply inline suppressions (# pipeward: ignore=...) & PW014 checks
    # ------------------------------------------------------------------
    ignore_map: dict[int, list[InlineIgnore]] = defaultdict(list)
    used_ignores: dict[int, set[str]] = defaultdict(set)
    pw014_findings: list[Finding] = []

    for ignore in doc.inline_ignores:
        if ignore.malformed:
            pw014_findings.append(
                _make_finding(
                    doc,
                    "PW014",
                    f"Malformed inline suppression directive '{ignore.raw_directive}'.",
                    ignore.line,
                )
            )
        if ignore.unknown_ids:
            bad = ", ".join(ignore.unknown_ids)
            pw014_findings.append(
                _make_finding(
                    doc,
                    "PW014",
                    f"Inline suppression references unknown rule ID(s): {bad}.",
                    ignore.line,
                )
            )
        for target_line in _target_lines_for_ignore(doc, ignore):
            ignore_map[target_line].append(ignore)

    kept_findings: list[Finding] = []
    suppressed_count = 0

    for finding in raw_findings:
        if finding.rule_id in cfg.ignore_rules:
            suppressed_count += 1
            continue

        matched_ignore: InlineIgnore | None = None
        for candidate in ignore_map.get(finding.line, ()):
            if candidate.ignore_all or finding.rule_id in candidate.rule_ids:
                matched_ignore = candidate
                break

        if matched_ignore is not None:
            used_ignores[matched_ignore.line].add(finding.rule_id)
            suppressed_count += 1
            if finding.severity is Severity.CRITICAL:
                pw014_findings.append(
                    _make_finding(
                        doc,
                        "PW014",
                        (
                            f"Inline suppression silences critical finding {finding.rule_id} "
                            f"on line {finding.line}; remediate instead of ignoring."
                        ),
                        matched_ignore.line,
                        job=finding.job,
                        step=finding.step,
                    )
                )
            continue

        kept_findings.append(finding)

    # Warn about stale / unused valid inline ignore directives
    for ignore in doc.inline_ignores:
        if ignore.malformed and not ignore.rule_ids and not ignore.ignore_all:
            continue
        if ignore.unknown_ids and not ignore.rule_ids and not ignore.ignore_all:
            continue
        used = used_ignores.get(ignore.line, set())
        if ignore.ignore_all:
            if not used:
                pw014_findings.append(
                    _make_finding(
                        doc,
                        "PW014",
                        f"Unused inline suppression '{ignore.raw_directive}' matched no findings.",
                        ignore.line,
                    )
                )
        else:
            unused_ids = sorted(ignore.rule_ids - used)
            if unused_ids:
                pw014_findings.append(
                    _make_finding(
                        doc,
                        "PW014",
                        (
                            "Stale inline suppression for rule(s) "
                            f"{', '.join(unused_ids)} matched no findings."
                        ),
                        ignore.line,
                    )
                )

    for pf in pw014_findings:
        if pf.rule_id in cfg.ignore_rules:
            suppressed_count += 1
        else:
            kept_findings.append(pf)

    # Apply min_severity filter
    filtered = [f for f in kept_findings if f.severity >= cfg.min_severity]
    filtered.sort(key=lambda f: (f.file, f.line, -f.severity.rank, f.rule_id))
    return filtered, suppressed_count


def analyze_paths(
    paths: list[Path | str] | None = None, config: Config | None = None
) -> ScanResult:
    """Discover and analyze workflow files across ``paths``."""
    cfg = config or Config()
    files = discover_workflow_files(paths)
    all_findings: list[Finding] = []
    scanned: list[str] = []
    errors: list[str] = []
    total_suppressed = 0

    for file_path in files:
        try:
            doc = load_workflow(file_path)
        except OSError as exc:
            errors.append(f"{file_path.as_posix()}: {exc}")
            continue
        scanned.append(doc.display_path)
        doc_findings, suppressed = analyze_workflow(doc, cfg)
        all_findings.extend(doc_findings)
        total_suppressed += suppressed

    all_findings.sort(key=lambda f: (f.file, f.line, -f.severity.rank, f.rule_id))
    return ScanResult(
        files_scanned=scanned,
        findings=all_findings,
        suppressed_count=total_suppressed,
        errors=errors,
    )
