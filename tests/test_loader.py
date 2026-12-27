"""Tests for pipeward.loader (SafeLoader, YAML 1.1 `on:` quirk, line mapping)."""

from __future__ import annotations

from pathlib import Path

from pipeward.loader import discover_workflow_files, parse_workflow_text


def test_yaml_11_on_boolean_quirk_normalized() -> None:
    raw = """name: Quirk Test
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
    doc = parse_workflow_text(raw, path="quirk.yml")
    assert doc.parse_error is None
    assert "on" in doc.data
    assert True not in doc.data
    assert doc.triggers == ["push"]
    assert doc.line_for_key(("on",)) == 2
    assert doc.line_for_key(("jobs", "build")) == 6
    assert doc.line_for_key(("jobs", "build", "steps", 0, "run")) == 9


def test_inline_on_list_and_string() -> None:
    doc_str = parse_workflow_text("on: workflow_dispatch\njobs: {}\n")
    assert doc_str.triggers == ["workflow_dispatch"]

    doc_list = parse_workflow_text("on: [push, pull_request]\njobs: {}\n")
    assert doc_list.triggers == ["push", "pull_request"]


def test_composite_action_detection() -> None:
    raw = """name: My Composite
runs:
  using: composite
  steps:
    - shell: bash
      run: echo hello
"""
    doc = parse_workflow_text(raw, path="action.yml")
    assert doc.is_composite_action is True
    assert doc.jobs == {}


def test_invalid_yaml_sets_parse_error() -> None:
    doc = parse_workflow_text("jobs:\n  bad: [unclosed\n", path="broken.yml")
    assert doc.parse_error is not None


def test_unsafe_yaml_tag_rejected_by_safeloader() -> None:
    raw = "name: !!python/object/apply:os.system ['echo pwned']\n"
    doc = parse_workflow_text(raw, path="evil.yml")
    assert doc.parse_error is not None


def test_find_substring_line() -> None:
    raw = """on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo first
          echo target_needle
"""
    doc = parse_workflow_text(raw)
    run_line = doc.line_for_value(("jobs", "a", "steps", 0, "run"))
    assert doc.find_substring_line(run_line, "target_needle") == 8


def test_discover_workflow_files_prefers_github_workflows(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf1 = wf_dir / "ci.yml"
    wf1.write_text("on: push\njobs: {}\n", encoding="utf-8")
    action_yml = tmp_path / "action.yml"
    action_yml.write_text("name: act\nruns:\n  using: composite\n  steps: []\n", encoding="utf-8")
    noise = tmp_path / "docker-compose.yml"
    noise.write_text("version: '3'\n", encoding="utf-8")

    found = discover_workflow_files([tmp_path])
    resolved = {p.resolve() for p in found}
    assert wf1.resolve() in resolved
    assert action_yml.resolve() in resolved
    assert noise.resolve() not in resolved
