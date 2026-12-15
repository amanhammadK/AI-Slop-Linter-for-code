"""Git diff integration for scanning staged or branch-changed Python lines."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_DIFF_HEADER_RE = re.compile(r"^\+\+\+ b/(.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


class GitDiffError(RuntimeError):
    """Raised when git diff inspection fails."""


@dataclass(frozen=True)
class DiffTargets:
    """Resolved Python files, changed line numbers, and optional staged blobs."""

    repo_root: Path
    files: list[Path]
    changed_lines: dict[Path, set[int]]
    source_overrides: dict[Path, str]


def _run_git(args: list[str], cwd: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitDiffError("git executable not found on PATH") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise GitDiffError(f"git {' '.join(args)} failed: {detail}")
    return proc.stdout


def parse_unified_diff(diff_text: str) -> dict[str, set[int]]:
    """Parse `git diff --unified=0` output into {posix_rel_path: set_of_added_lines}."""
    file_lines: dict[str, set[int]] = {}
    current_file: str | None = None

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            if line == "+++ /dev/null":
                current_file = None
                continue
            match = _DIFF_HEADER_RE.match(line)
            if match:
                current_file = match.group(1).strip()
                file_lines.setdefault(current_file, set())
            else:
                current_file = None
            continue

        if current_file is None:
            continue

        hunk = _HUNK_HEADER_RE.match(line)
        if hunk:
            start = int(hunk.group(1))
            count = int(hunk.group(2)) if hunk.group(2) is not None else 1
            if count > 0:
                file_lines[current_file].update(range(start, start + count))

    return {path: lines for path, lines in file_lines.items() if lines}


def get_git_diff_targets(
    cwd: Path,
    *,
    staged: bool = False,
    diff_base: str | None = None,
    filter_paths: list[Path] | None = None,
) -> DiffTargets:
    """Resolve changed Python files and line numbers from git diff."""
    top_level = _run_git(["rev-parse", "--show-toplevel"], cwd=cwd).strip()
    repo_root = Path(top_level).resolve()

    cmd = ["diff", "--unified=0", "--no-color", "--diff-filter=ACMR"]
    if staged:
        cmd.append("--cached")
    elif diff_base:
        cmd.append(diff_base)
    cmd.extend(["--", "*.py"])

    diff_output = _run_git(cmd, cwd=repo_root)
    parsed = parse_unified_diff(diff_output)

    resolved_filters = [p.resolve() for p in (filter_paths or ())]
    files: list[Path] = []
    changed_lines: dict[Path, set[int]] = {}
    source_overrides: dict[Path, str] = {}

    for rel_posix, lines in sorted(parsed.items()):
        abs_path = (repo_root / rel_posix).resolve()
        if resolved_filters and not _matches_any_filter(abs_path, resolved_filters):
            continue
        if staged:
            blob = _run_git(["show", f":{rel_posix}"], cwd=repo_root)
            source_overrides[abs_path] = blob
            files.append(abs_path)
            changed_lines[abs_path] = lines
        elif abs_path.is_file():
            files.append(abs_path)
            changed_lines[abs_path] = lines

    return DiffTargets(
        repo_root=repo_root,
        files=files,
        changed_lines=changed_lines,
        source_overrides=source_overrides,
    )


def _matches_any_filter(candidate: Path, filters: list[Path]) -> bool:
    for flt in filters:
        if candidate == flt:
            return True
        try:
            candidate.relative_to(flt)
            return True
        except ValueError:
            continue
    return False
