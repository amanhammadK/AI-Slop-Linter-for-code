"""Output formatters for table, JSON, and SARIF 2.1.0 reports."""

from __future__ import annotations

import json
from typing import Any

from slop_lint.models import RULES, ScanResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/amanhammadK/AI-Slop-Linter-for-code"


def format_table(result: ScanResult) -> str:
    """Format scan findings as an aligned ASCII table with summary footer."""
    if not result.findings:
        return f"No issues found across {result.files_scanned} file(s)."

    headers = ("LOCATION", "RULE", "SEVERITY", "MESSAGE")
    rows = [
        (
            f"{f.path}:{f.line}:{f.column}",
            f.rule_id,
            f.severity.value.upper(),
            f.message,
        )
        for f in result.findings
    ]

    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    # Keep message column unpadded on the right for clean terminal output.
    header_line = (
        f"{headers[0]:<{widths[0]}}  "
        f"{headers[1]:<{widths[1]}}  "
        f"{headers[2]:<{widths[2]}}  "
        f"{headers[3]}"
    )
    sep_line = "-" * len(header_line)
    body_lines = [
        f"{r[0]:<{widths[0]}}  {r[1]:<{widths[1]}}  {r[2]:<{widths[2]}}  {r[3]}" for r in rows
    ]
    summary = (
        f"\nFound {len(result.findings)} issue(s) "
        f"({result.error_count} error(s), {result.warning_count} warning(s)) "
        f"in {result.files_scanned} file(s)."
    )
    return "\n".join([header_line, sep_line, *body_lines, summary])


def format_json(result: ScanResult, version: str) -> str:
    """Format scan findings as structured JSON."""
    payload: dict[str, Any] = {
        "tool": "slop-lint",
        "version": version,
        "summary": {
            "files_scanned": result.files_scanned,
            "total_findings": len(result.findings),
            "errors": result.error_count,
            "warnings": result.warning_count,
        },
        "findings": [finding.to_dict() for finding in result.findings],
    }
    if result.errors:
        payload["errors"] = result.errors
    return json.dumps(payload, indent=2)


def format_sarif(result: ScanResult, version: str) -> str:
    """Format scan findings as a SARIF 2.1.0 document."""
    sarif_rules = [
        {
            "id": spec.code,
            "name": spec.name,
            "shortDescription": {"text": spec.summary},
            "fullDescription": {"text": spec.help_text},
            "defaultConfiguration": {"level": spec.default_severity.sarif_level},
            "helpUri": f"{TOOL_INFO_URI}#rules",
        }
        for spec in RULES.values()
    ]

    sarif_results = []
    for finding in result.findings:
        region: dict[str, Any] = {
            "startLine": finding.line,
            "startColumn": finding.column,
        }
        if finding.end_line is not None and finding.end_line >= finding.line:
            region["endLine"] = finding.end_line
        if finding.end_column is not None and finding.end_column >= 1:
            region["endColumn"] = finding.end_column
        if finding.snippet:
            region["snippet"] = {"text": finding.snippet}

        sarif_results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.severity.sarif_level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": finding.path.replace("\\", "/"),
                            },
                            "region": region,
                        }
                    }
                ],
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "slop-lint",
                        "version": version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def format_rules_table() -> str:
    """Format the built-in rules catalog as an aligned ASCII table."""
    headers = ("RULE", "NAME", "DEFAULT", "DESCRIPTION")
    rows = [
        (spec.code, spec.name, spec.default_severity.value, spec.summary) for spec in RULES.values()
    ]
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    header_line = (
        f"{headers[0]:<{widths[0]}}  "
        f"{headers[1]:<{widths[1]}}  "
        f"{headers[2]:<{widths[2]}}  "
        f"{headers[3]}"
    )
    sep_line = "-" * len(header_line)
    body = [f"{r[0]:<{widths[0]}}  {r[1]:<{widths[1]}}  {r[2]:<{widths[2]}}  {r[3]}" for r in rows]
    return "\n".join([header_line, sep_line, *body])


def format_rules_json() -> str:
    """Format the built-in rules catalog as JSON."""
    payload = [
        {
            "code": spec.code,
            "name": spec.name,
            "default_severity": spec.default_severity.value,
            "summary": spec.summary,
            "help": spec.help_text,
        }
        for spec in RULES.values()
    ]
    return json.dumps(payload, indent=2)
