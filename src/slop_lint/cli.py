"""Command-line interface for slop-lint."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from slop_lint import __version__
from slop_lint.analyzer import scan_paths
from slop_lint.config import load_config
from slop_lint.git_diff import GitDiffError, get_git_diff_targets
from slop_lint.models import RULES, ScanResult, Severity
from slop_lint.reporters import (
    format_json,
    format_rules_json,
    format_rules_table,
    format_sarif,
    format_table,
)


def _parse_ignore_rules(raw_values: list[str] | None) -> set[str]:
    ignored: set[str] = set()
    if not raw_values:
        return ignored
    for item in raw_values:
        for part in item.split(","):
            code = part.strip().upper()
            if not code:
                continue
            if code not in RULES:
                valid = ", ".join(sorted(RULES))
                raise ValueError(f"Unknown rule '{code}'. Valid rules: {valid}")
            ignored.add(code)
    return ignored


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argparse CLI parser."""
    parser = argparse.ArgumentParser(
        prog="slop-lint",
        description=(
            "AST-based static analyzer that detects LLM-generated Python code defects, "
            "placeholder stubs, swallowed exceptions, and tautological tests."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"slop-lint {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan Python files, directories, or git diffs for code defects.",
    )
    scan_parser.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to scan (defaults to current directory).",
    )
    scan_parser.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default=None,
        help="Output format (default: table, or value from .sloplint.toml).",
    )
    scan_parser.add_argument(
        "--severity",
        choices=("error", "warning"),
        default=None,
        help="Minimum finding severity to report (default: warning).",
    )
    scan_parser.add_argument(
        "--ignore-rule",
        action="append",
        dest="ignore_rules",
        metavar="RULE",
        help="Rule code(s) to ignore; repeatable or comma-separated (e.g. SLOP006).",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "none"),
        default=None,
        help="Exit non-zero when findings meet this threshold (default: error).",
    )
    scan_parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Explicit path to .sloplint.toml configuration file.",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Additional file or directory pattern to exclude (repeatable).",
    )
    diff_group = scan_parser.add_mutually_exclusive_group()
    diff_group.add_argument(
        "--staged",
        action="store_true",
        help="Git-diff mode: scan only staged Python additions/modifications.",
    )
    diff_group.add_argument(
        "--diff-base",
        metavar="REF",
        default=None,
        help="Git-diff mode: scan only Python lines changed relative to git REF.",
    )

    rules_parser = subparsers.add_parser(
        "rules",
        help="List all built-in SLOP001-SLOP007 static analysis rules.",
    )
    rules_parser.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format for rules catalog (default: table).",
    )

    return parser


def _run_scan(args: argparse.Namespace) -> int:
    cwd = Path.cwd()
    raw_paths = [Path(p) for p in args.paths] if args.paths else []

    if not args.staged and not args.diff_base:
        if not raw_paths:
            raw_paths = [cwd]
        for p in raw_paths:
            if not p.exists():
                print(f"error: path does not exist: {p}", file=sys.stderr)
                return 2

    search_dir = raw_paths[0] if raw_paths else cwd
    try:
        config = load_config(config_path=args.config, search_dir=search_dir)
        cli_ignores = _parse_ignore_rules(args.ignore_rules)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    config.ignore_rules.update(cli_ignores)
    if args.format is not None:
        config.output_format = args.format
    if args.severity is not None:
        config.min_severity = Severity.from_str(args.severity)
    if args.fail_on is not None:
        config.fail_on = args.fail_on
    if args.exclude:
        config.exclude.extend(args.exclude)

    if args.staged or args.diff_base:
        try:
            diff_targets = get_git_diff_targets(
                cwd=cwd,
                staged=args.staged,
                diff_base=args.diff_base,
                filter_paths=raw_paths or None,
            )
        except GitDiffError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if not diff_targets.files:
            result = ScanResult()
        else:
            result = scan_paths(
                diff_targets.files,
                config=config,
                repo_root=diff_targets.repo_root,
                line_filters=diff_targets.changed_lines,
                source_overrides=diff_targets.source_overrides,
            )
    else:
        repo_root = raw_paths[0] if len(raw_paths) == 1 and raw_paths[0].is_dir() else cwd
        result = scan_paths(raw_paths, config=config, repo_root=repo_root)

    if config.output_format == "json":
        output = format_json(result, version=__version__)
    elif config.output_format == "sarif":
        output = format_sarif(result, version=__version__)
    else:
        output = format_table(result)

    print(output)
    for err in result.errors:
        print(f"warning: {err}", file=sys.stderr)

    return 1 if result.has_failure(config.fail_on) else 0


def _run_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        print(format_rules_json())
    else:
        print(format_rules_table())
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _run_scan(args)
    if args.command == "rules":
        return _run_rules(args)
    parser.error(f"Unknown command: {args.command}")
    return 2
