"""Core data structures and rule registry for slop_lint."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity level."""

    WARNING = "warning"
    ERROR = "error"

    @property
    def rank(self) -> int:
        return 1 if self is Severity.WARNING else 2

    @property
    def sarif_level(self) -> str:
        return "error" if self is Severity.ERROR else "warning"

    @classmethod
    def from_str(cls, value: str) -> Severity:
        normalized = value.strip().lower()
        if normalized == "error":
            return cls.ERROR
        if normalized == "warning":
            return cls.WARNING
        raise ValueError(f"Unsupported severity '{value}'. Expected 'error' or 'warning'.")


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing a static analysis rule."""

    code: str
    name: str
    default_severity: Severity
    summary: str
    help_text: str


@dataclass(frozen=True)
class Finding:
    """A single static analysis finding emitted by a rule."""

    rule_id: str
    severity: Severity
    path: str
    line: int
    column: int
    message: str
    end_line: int | None = None
    end_column: int | None = None
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-compatible dictionary."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "end_line": self.end_line if self.end_line is not None else self.line,
            "end_column": self.end_column if self.end_column is not None else self.column,
            "message": self.message,
            "snippet": self.snippet,
        }


@dataclass
class ScanResult:
    """Aggregated outcome of scanning one or more Python files."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.findings if item.severity is Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.findings if item.severity is Severity.WARNING)

    def has_failure(self, fail_on: str) -> bool:
        """Return True if findings meet or exceed the configured fail_on threshold."""
        threshold = fail_on.strip().lower()
        if threshold == "none":
            return False
        if threshold == "warning":
            return len(self.findings) > 0
        if threshold == "error":
            return self.error_count > 0
        raise ValueError(f"Unsupported fail-on threshold '{fail_on}'.")


RULES: dict[str, RuleSpec] = {
    "SLOP001": RuleSpec(
        code="SLOP001",
        name="placeholder-stub",
        default_severity=Severity.ERROR,
        summary="Placeholder function stub or unfinished TODO/FIXME marker",
        help_text=(
            "Flags non-abstract functions whose body only contains pass, Ellipsis (...), "
            "or raise NotImplementedError, as well as TODO/FIXME/PLACEHOLDER comments."
        ),
    ),
    "SLOP002": RuleSpec(
        code="SLOP002",
        name="silent-broad-except",
        default_severity=Severity.ERROR,
        summary="Broad exception handler silently swallowing failures",
        help_text=(
            "Flags bare except or except Exception/BaseException blocks whose body only "
            "executes pass, Ellipsis (...), or a bare/None return."
        ),
    ),
    "SLOP003": RuleSpec(
        code="SLOP003",
        name="tautological-test",
        default_severity=Severity.ERROR,
        summary="Tautological assertion or test function without assertions",
        help_text=(
            "Flags assertions that always evaluate to True (such as assert True or "
            "assert x == x) and pytest test functions that perform no assertions."
        ),
    ),
    "SLOP004": RuleSpec(
        code="SLOP004",
        name="unresolvable-import",
        default_severity=Severity.ERROR,
        summary="Hallucinated or unresolvable local, stdlib, or undeclared import",
        help_text=(
            "Verifies imports against sys.stdlib_module_names, repository modules and "
            "packages, declared dependencies, and the active Python environment."
        ),
    ),
    "SLOP005": RuleSpec(
        code="SLOP005",
        name="dead-code-or-duplicate-key",
        default_severity=Severity.WARNING,
        summary="Unreachable statements after return/raise or duplicate dict keys",
        help_text=(
            "Detects dead statements following return, raise, break, or continue in "
            "the same block, and duplicate literal keys in dictionary literals."
        ),
    ),
    "SLOP006": RuleSpec(
        code="SLOP006",
        name="comment-bloat-or-boilerplate-doc",
        default_severity=Severity.WARNING,
        summary="Excessive comment-to-code bloat or docstring restating signature",
        help_text=(
            "Detects files or functions with disproportionate narrative comment ratios "
            "and boilerplate docstrings that merely restate the function name and arguments."
        ),
    ),
    "SLOP007": RuleSpec(
        code="SLOP007",
        name="placeholder-secret-or-url",
        default_severity=Severity.ERROR,
        summary="Hardcoded placeholder API key, credential, or example.com URL",
        help_text=(
            "Flags string literals in executable code containing placeholder keys "  # noqa: SLOP007
            "(sk-..., your-api-key, YOUR_TOKEN) or placeholder URLs like example.com."
        ),
    ),
}
