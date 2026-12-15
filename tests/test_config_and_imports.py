"""Tests for .sloplint.toml config loading, TOML fallback parser, and SLOP004 imports."""

from __future__ import annotations

from pathlib import Path

import pytest

from slop_lint import Severity, load_config, scan_paths
from slop_lint.config import parse_toml_fallback


def test_parse_toml_fallback_handles_tables_arrays_numbers_and_comments() -> None:
    toml_text = """
# Top comment
[slop_lint]
format = "sarif"
severity = "error" # trailing comment
fail_on = "warning"
ignore_rules = [
    "SLOP005",
    "SLOP006",
]
known_third_party = ["my_sdk", "custom_pkg"]
max_comment_ratio = 0.75
min_code_lines = 12

[rules]
SLOP005 = "error"
"""
    parsed = parse_toml_fallback(toml_text)
    assert parsed["slop_lint"]["format"] == "sarif"
    assert parsed["slop_lint"]["severity"] == "error"
    assert parsed["slop_lint"]["ignore_rules"] == ["SLOP005", "SLOP006"]
    assert parsed["slop_lint"]["max_comment_ratio"] == 0.75
    assert parsed["slop_lint"]["min_code_lines"] == 12
    assert parsed["rules"]["SLOP005"] == "error"


def test_config_auto_discovery_and_rule_overrides(tmp_path: Path) -> None:
    (tmp_path / ".sloplint.toml").write_text(
        """
[slop_lint]
format = "json"
severity = "warning"
fail_on = "warning"
ignore_rules = ["SLOP006"]
known_third_party = ["corp_auth"]

[rules]
SLOP005 = "error"
""",
        encoding="utf-8",
    )
    nested = tmp_path / "pkg" / "sub"
    nested.mkdir(parents=True)

    cfg = load_config(search_dir=nested)
    assert cfg.config_path == tmp_path / ".sloplint.toml"
    assert cfg.output_format == "json"
    assert cfg.fail_on == "warning"
    assert "SLOP006" in cfg.ignore_rules
    assert "corp_auth" in cfg.known_third_party
    assert cfg.effective_severity("SLOP005") is Severity.ERROR


def test_config_rejects_unknown_rule(tmp_path: Path) -> None:
    bad_cfg = tmp_path / ".sloplint.toml"
    bad_cfg.write_text('ignore_rules = ["SLOP999"]\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Unknown rule 'SLOP999'"):
        load_config(config_path=bad_cfg)


def test_slop004_verifies_stdlib_local_declared_and_hallucinated_imports(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        """
[project]
name = "demo"
version = "0.1.0"
dependencies = ["pyyaml>=6.0", "httpx>=0.27"]
""",
        encoding="utf-8",
    )
    pkg = tmp_path / "src" / "demo_pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
    (pkg / "helpers.py").write_text(
        "def clean(x: str) -> str:\n    return x.strip()\n", encoding="utf-8"
    )
    (pkg / "app.py").write_text(
        """
import json
import os.path
import yaml
import httpx
from demo_pkg import VALUE
from .helpers import clean
from .ghost_module import missing_fn
import json.nonexistent_fast_parser
import totally_hallucinated_ai_lib

try:
    import optional_speedup_pkg
except ImportError:
    optional_speedup_pkg = None
""",
        encoding="utf-8",
    )

    result = scan_paths([tmp_path], repo_root=tmp_path)
    slop4 = [f for f in result.findings if f.rule_id == "SLOP004"]
    assert len(slop4) == 3
    joined = "\n".join(f.message for f in slop4)
    assert "ghost_module" in joined
    assert "json.nonexistent_fast_parser" in joined
    assert "totally_hallucinated_ai_lib" in joined
    # Declared, stdlib, local, and try/except optional imports must not be flagged.
    assert "yaml" not in joined
    assert "httpx" not in joined
    assert "optional_speedup_pkg" not in joined
