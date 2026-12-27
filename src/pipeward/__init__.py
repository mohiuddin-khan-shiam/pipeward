"""pipeward — Zero-execution GitHub Actions security and hygiene linter."""

from pipeward.analyzer import analyze_paths, analyze_workflow, load_config
from pipeward.loader import load_workflow
from pipeward.models import (
    Config,
    Finding,
    RuleDefinition,
    ScanResult,
    Severity,
    SummaryReport,
    WorkflowDocument,
    WorkflowSummary,
)
from pipeward.rules import RULES
from pipeward.summary import summarize_paths, summarize_workflow

__version__ = "0.1.0"

__all__ = [
    "RULES",
    "Config",
    "Finding",
    "RuleDefinition",
    "ScanResult",
    "Severity",
    "SummaryReport",
    "WorkflowDocument",
    "WorkflowSummary",
    "__version__",
    "analyze_paths",
    "analyze_workflow",
    "load_config",
    "load_workflow",
    "summarize_paths",
    "summarize_workflow",
]
