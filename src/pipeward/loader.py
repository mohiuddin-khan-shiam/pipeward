"""Line-aware, zero-execution GitHub Actions YAML parser."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from pipeward.models import InlineIgnore, WorkflowDocument
from pipeward.rules import RULES

_IGNORE_COMMENT_RE = re.compile(
    r"#\s*pipeward\s*:\s*ignore\s*(?:=\s*([^\r\n#]*))?",
    re.IGNORECASE,
)
_RULE_ID_RE = re.compile(r"^PW\d{3}$", re.IGNORECASE)
_WORKFLOW_EXTENSIONS = {".yml", ".yaml"}


def _normalize_root_key(key: Any) -> str:
    """Normalize YAML 1.1 boolean ``True`` at document root to ``'on'``."""
    if key is True:
        return "on"
    return str(key)


def _walk_node(
    node: yaml.Node,
    path: tuple[str | int, ...],
    key_lines: dict[tuple[str | int, ...], int],
    value_lines: dict[tuple[str | int, ...], int],
    *,
    is_root: bool = False,
) -> None:
    """Recursively collect 1-indexed key and value line numbers from PyYAML AST nodes."""
    value_lines[path] = node.start_mark.line + 1
    if isinstance(node, yaml.MappingNode):
        for key_node, val_node in node.value:
            raw_key: Any = key_node.value
            if isinstance(key_node, yaml.ScalarNode) and key_node.tag == "tag:yaml.org,2002:bool":
                if is_root and raw_key.lower() in {"on", "true", "yes", "y"}:
                    key_name = "on"
                else:
                    key_name = str(raw_key)
            else:
                key_name = str(raw_key)
            child_path = (*path, key_name)
            key_lines[child_path] = key_node.start_mark.line + 1
            _walk_node(val_node, child_path, key_lines, value_lines, is_root=False)
    elif isinstance(node, yaml.SequenceNode):
        for idx, item_node in enumerate(node.value):
            child_path = (*path, idx)
            key_lines[child_path] = item_node.start_mark.line + 1
            _walk_node(item_node, child_path, key_lines, value_lines, is_root=False)


def _parse_inline_ignores(lines: list[str]) -> list[InlineIgnore]:
    """Extract ``# pipeward: ignore=...`` comments from source lines."""
    ignores: list[InlineIgnore] = []
    for line_no, text in enumerate(lines, start=1):
        match = _IGNORE_COMMENT_RE.search(text)
        if not match:
            continue
        raw_directive = match.group(0).strip()
        raw_value = match.group(1)
        if raw_value is None or not raw_value.strip():
            ignores.append(
                InlineIgnore(
                    line=line_no,
                    raw_directive=raw_directive,
                    rule_ids=frozenset(),
                    malformed=True,
                )
            )
            continue

        # Allow optional trailing notes separated by '--' or whitespace after rule list
        token_blob = raw_value.strip().split("--", 1)[0].strip()
        if not token_blob:
            ignores.append(
                InlineIgnore(
                    line=line_no,
                    raw_directive=raw_directive,
                    rule_ids=frozenset(),
                    malformed=True,
                )
            )
            continue

        raw_tokens = [tok.strip() for tok in token_blob.split(",") if tok.strip()]
        if not raw_tokens:
            ignores.append(
                InlineIgnore(
                    line=line_no,
                    raw_directive=raw_directive,
                    rule_ids=frozenset(),
                    malformed=True,
                )
            )
            continue

        rule_ids: set[str] = set()
        unknown_ids: list[str] = []
        ignore_all = False
        malformed = False

        for tok in raw_tokens:
            upper = tok.upper()
            if upper == "ALL":
                ignore_all = True
                continue
            if not _RULE_ID_RE.match(upper):
                malformed = True
                unknown_ids.append(tok)
                continue
            if upper not in RULES:
                unknown_ids.append(upper)
            else:
                rule_ids.add(upper)

        ignores.append(
            InlineIgnore(
                line=line_no,
                raw_directive=raw_directive,
                rule_ids=frozenset(rule_ids),
                ignore_all=ignore_all,
                malformed=malformed,
                unknown_ids=tuple(unknown_ids),
            )
        )
    return ignores


def _normalize_document_dict(raw_data: Any) -> dict[str, Any]:
    """Normalize top-level YAML keys (converting YAML 1.1 ``True`` to ``'on'``)."""
    if not isinstance(raw_data, dict):
        return {}
    normalized: dict[str, Any] = {}
    for key, value in raw_data.items():
        norm_key = _normalize_root_key(key)
        normalized[norm_key] = value
    return normalized


def _is_composite_action(path: Path, data: dict[str, Any]) -> bool:
    """Heuristically identify a GitHub Actions composite ``action.yml`` file."""
    runs = data.get("runs")
    if isinstance(runs, dict) and str(runs.get("using", "")).lower() == "composite":
        return True
    return path.name.lower() in {"action.yml", "action.yaml"} and "jobs" not in data


def parse_workflow_text(raw_text: str, path: Path | str = "<memory>") -> WorkflowDocument:
    """Parse GitHub Actions YAML text using ``yaml.SafeLoader`` with line tracking."""
    doc_path = Path(path)
    lines = raw_text.splitlines()
    key_lines: dict[tuple[str | int, ...], int] = {}
    value_lines: dict[tuple[str | int, ...], int] = {}
    inline_ignores = _parse_inline_ignores(lines)

    loader = yaml.SafeLoader(raw_text)
    try:
        root_node = loader.get_single_node()
        if root_node is None:
            return WorkflowDocument(
                path=doc_path,
                raw_text=raw_text,
                lines=lines,
                data={},
                key_lines=key_lines,
                value_lines=value_lines,
                inline_ignores=inline_ignores,
                is_composite_action=False,
            )
        _walk_node(root_node, (), key_lines, value_lines, is_root=True)
        raw_data = loader.construct_document(root_node)
    except yaml.YAMLError as exc:
        return WorkflowDocument(
            path=doc_path,
            raw_text=raw_text,
            lines=lines,
            data={},
            key_lines=key_lines,
            value_lines=value_lines,
            inline_ignores=inline_ignores,
            parse_error=str(exc),
        )
    finally:
        loader.dispose()

    if raw_data is None:
        data: dict[str, Any] = {}
    elif isinstance(raw_data, dict):
        data = _normalize_document_dict(raw_data)
    else:
        return WorkflowDocument(
            path=doc_path,
            raw_text=raw_text,
            lines=lines,
            data={},
            key_lines=key_lines,
            value_lines=value_lines,
            inline_ignores=inline_ignores,
            parse_error="Workflow YAML root must be a mapping.",
        )

    return WorkflowDocument(
        path=doc_path,
        raw_text=raw_text,
        lines=lines,
        data=data,
        key_lines=key_lines,
        value_lines=value_lines,
        inline_ignores=inline_ignores,
        is_composite_action=_is_composite_action(doc_path, data),
    )


def load_workflow(path: Path | str) -> WorkflowDocument:
    """Read and parse a workflow or composite action YAML file without executing anything."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    return parse_workflow_text(raw_text, path=file_path)


def discover_workflow_files(paths: list[Path | str] | None = None) -> list[Path]:
    """Discover ``.yml``/``.yaml`` workflow and composite action files from target paths."""
    targets = [Path(p) for p in paths] if paths else [Path(".")]
    discovered: list[Path] = []
    seen: set[Path] = set()

    for target in targets:
        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(target)
            continue

        if not target.is_dir():
            continue

        # If pointing at a repo root, prefer .github/workflows plus root action.yml/yaml
        wf_dir = target / ".github" / "workflows"
        if wf_dir.is_dir() and target.name != "workflows":
            candidates = sorted(
                p
                for p in wf_dir.rglob("*")
                if p.is_file() and p.suffix.lower() in _WORKFLOW_EXTENSIONS
            )
            for name in ("action.yml", "action.yaml"):
                action_file = target / name
                if action_file.is_file():
                    candidates.append(action_file)
        else:
            candidates = sorted(
                p
                for p in target.rglob("*")
                if p.is_file() and p.suffix.lower() in _WORKFLOW_EXTENSIONS
            )

        for candidate in candidates:
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(candidate)

    return discovered
