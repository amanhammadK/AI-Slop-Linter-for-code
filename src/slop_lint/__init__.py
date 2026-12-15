"""AST-based static analyzer for detecting LLM-generated Python code defects."""

from __future__ import annotations

__version__ = "0.1.0"

from slop_lint.analyzer import scan_file, scan_paths, scan_source
from slop_lint.config import Config, load_config
from slop_lint.models import RULES, Finding, RuleSpec, ScanResult, Severity

__all__ = [
    "RULES",
    "Config",
    "Finding",
    "RuleSpec",
    "ScanResult",
    "Severity",
    "__version__",
    "load_config",
    "scan_file",
    "scan_paths",
    "scan_source",
]
