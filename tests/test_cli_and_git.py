"""End-to-end CLI, SARIF/JSON/table reporter, and git-diff-only mode tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from slop_lint.cli import main
from slop_lint.git_diff import parse_unified_diff
from slop_lint.models import RULES


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def test_rules_subcommand_table_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    rc_table = main(["rules"])
    out_table = capsys.readouterr().out
    assert rc_table == 0
    for code in RULES:
        assert code in out_table

    rc_json = main(["rules", "--format", "json"])
    out_json = capsys.readouterr().out
    assert rc_json == 0
    parsed = json.loads(out_json)
    assert len(parsed) == len(RULES)
    assert {entry["code"] for entry in parsed} == set(RULES)


def test_cli_scan_formats_and_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "sample.py"
    target.write_text(
        """
def unfinished():
    pass

def dead_tail() -> int:
    return 1
    return 2
""",
        encoding="utf-8",
    )

    # Default fail-on=error -> exit code 1 due to SLOP001
    rc_table = main(["scan", str(target)])
    out_table = capsys.readouterr().out
    assert rc_table == 1
    assert "SLOP001" in out_table
    assert "SLOP005" in out_table

    # JSON output with --ignore-rule SLOP001 -> only warning SLOP005 remains -> exit code 0
    rc_json = main(["scan", str(target), "--format", "json", "--ignore-rule", "SLOP001"])
    out_json = capsys.readouterr().out
    assert rc_json == 0
    payload = json.loads(out_json)
    assert payload["summary"]["total_findings"] == 1
    assert payload["findings"][0]["rule_id"] == "SLOP005"

    # Same with --fail-on warning -> exit code 1
    rc_warn = main(["scan", str(target), "--ignore-rule", "SLOP001", "--fail-on", "warning"])
    capsys.readouterr()
    assert rc_warn == 1

    # --severity error filters out SLOP005 warning
    rc_sev = main(
        ["scan", str(target), "--format", "json", "--severity", "error", "--fail-on", "none"]
    )
    sev_payload = json.loads(capsys.readouterr().out)
    assert rc_sev == 0
    assert [f["rule_id"] for f in sev_payload["findings"]] == ["SLOP001"]

    # SARIF 2.1.0 output validation
    rc_sarif = main(["scan", str(target), "--format", "sarif", "--fail-on", "none"])
    sarif_doc = json.loads(capsys.readouterr().out)
    assert rc_sarif == 0
    assert sarif_doc["version"] == "2.1.0"
    run = sarif_doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "slop-lint"
    assert len(run["tool"]["driver"]["rules"]) == len(RULES)
    assert len(run["results"]) == 2
    first_loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert "\\" not in first_loc["artifactLocation"]["uri"]
    assert first_loc["region"]["startLine"] >= 1


def test_cli_error_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc_missing = main(["scan", str(tmp_path / "does_not_exist.py")])
    err_missing = capsys.readouterr().err
    assert rc_missing == 2
    assert "does not exist" in err_missing

    valid_file = tmp_path / "ok.py"
    valid_file.write_text("x = 1\n", encoding="utf-8")
    rc_bad_rule = main(["scan", str(valid_file), "--ignore-rule", "SLOP404"])
    err_bad_rule = capsys.readouterr().err
    assert rc_bad_rule == 2
    assert "Unknown rule" in err_bad_rule


def test_parse_unified_diff_extracts_added_line_numbers() -> None:
    diff = """diff --git a/pkg/mod.py b/pkg/mod.py
index 1111111..2222222 100644
--- a/pkg/mod.py
+++ b/pkg/mod.py
@@ -4,0 +5,3 @@ def existing():
+def stub():
+    pass
+
@@ -20 +23 @@ def other():
+    return None
"""
    parsed = parse_unified_diff(diff)
    assert parsed == {"pkg/mod.py": {5, 6, 7, 23}}


def test_git_diff_staged_and_diff_base_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.name", "Test User")
    _git(tmp_path, "config", "user.email", "test@localhost")

    # Initial commit with an existing pre-existing stub on line 1 (should be ignored in diff mode)
    mod = tmp_path / "service.py"
    mod.write_text("def legacy_stub():\n    pass\n", encoding="utf-8")
    _git(tmp_path, "add", "service.py")
    _git(tmp_path, "commit", "-m", "initial")

    # Stage a new silent broad except on lines 4-8
    mod.write_text(
        "def legacy_stub():\n"
        "    pass\n"
        "\n"
        "def newly_added():\n"
        "    try:\n"
        "        return 1 / 0\n"
        "    except Exception:\n"
        "        pass\n",
        encoding="utf-8",
    )
    _git(tmp_path, "add", "service.py")

    # Add an UNSTAGED change afterwards to confirm --staged inspects the git index blob
    mod.write_text(
        mod.read_text(encoding="utf-8") + "\ndef unstaged_stub():\n    raise NotImplementedError\n",
        encoding="utf-8",
    )

    monkeypatch.chdir(tmp_path)

    # --staged should flag ONLY SLOP002 from lines 4-8 (NOT legacy_stub, NOT unstaged_stub)
    rc_staged = main(["scan", "--staged", "--format", "json"])
    staged_payload = json.loads(capsys.readouterr().out)
    assert rc_staged == 1
    assert [f["rule_id"] for f in staged_payload["findings"]] == ["SLOP002"]

    # --diff-base HEAD compares working tree to HEAD: sees both SLOP002 and unstaged SLOP001,
    # still excludes unchanged legacy_stub on line 1!
    rc_base = main(["scan", "--diff-base", "HEAD", "--format", "json"])
    base_payload = json.loads(capsys.readouterr().out)
    assert rc_base == 1
    assert [f["rule_id"] for f in base_payload["findings"]] == ["SLOP002", "SLOP001"]
    assert all(f["line"] > 2 for f in base_payload["findings"])


def test_cli_clean_directory_returns_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    clean = tmp_path / "math_ops.py"
    clean.write_text(
        '''"""Arithmetic utilities for pricing workflows."""


def add_tax(subtotal: float, rate: float) -> float:
    """Apply a fractional sales-tax multiplier to a pre-tax subtotal."""
    return round(subtotal * (1.0 + rate), 2)
''',
        encoding="utf-8",
    )
    rc = main(["scan", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "No issues found across 1 file(s)." in out


def test_dogfood_own_source_tree_is_clean() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    src_dir = repo_root / "src"
    rc = main(["scan", str(src_dir), "--fail-on", "warning"])
    assert rc == 0
