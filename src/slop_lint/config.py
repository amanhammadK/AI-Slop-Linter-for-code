"""Configuration discovery and .sloplint.toml parsing (Python 3.10+ stdlib only)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from slop_lint.models import RULES, Severity

try:
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    _tomllib = None  # type: ignore[assignment]

DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "build",
    "dist",
    "node_modules",
    ".tox",
    ".eggs",
)


@dataclass
class Config:
    """Runtime configuration for slop-lint."""

    output_format: str = "table"
    min_severity: Severity = Severity.WARNING
    fail_on: str = "error"
    ignore_rules: set[str] = field(default_factory=set)
    rule_severities: dict[str, Severity] = field(default_factory=dict)
    exclude: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    known_third_party: set[str] = field(default_factory=set)
    max_comment_ratio: float = 0.6
    min_code_lines: int = 10
    config_path: Path | None = None

    def effective_severity(self, rule_id: str) -> Severity:
        """Return configured or default severity for a rule."""
        if rule_id in self.rule_severities:
            return self.rule_severities[rule_id]
        return RULES[rule_id].default_severity

    def is_rule_enabled(self, rule_id: str) -> bool:
        """Return True when rule_id is not ignored."""
        return rule_id not in self.ignore_rules


def _strip_toml_comment(line: str) -> str:
    """Remove trailing TOML comments while preserving # inside quoted strings."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _parse_toml_value(raw: str) -> Any:
    """Parse a scalar or flat array TOML value for Python 3.10 fallback."""
    val = raw.strip()
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith('"') and val.endswith('"'):
        return ast.literal_eval(val)
    if val.startswith("'") and val.endswith("'"):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        current: list[str] = []
        in_single = False
        in_double = False
        escaped = False
        depth = 0
        for ch in inner:
            if escaped:
                current.append(ch)
                escaped = False
                continue
            if ch == "\\" and in_double:
                current.append(ch)
                escaped = True
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                current.append(ch)
            elif ch == "'" and not in_double:
                in_single = not in_single
                current.append(ch)
            elif ch == "[" and not in_single and not in_double:
                depth += 1
                current.append(ch)
            elif ch == "]" and not in_single and not in_double:
                depth -= 1
                current.append(ch)
            elif ch == "," and depth == 0 and not in_single and not in_double:
                token = "".join(current).strip()
                if token:
                    items.append(_parse_toml_value(token))
                current = []
            else:
                current.append(ch)
        tail = "".join(current).strip()
        if tail:
            items.append(_parse_toml_value(tail))
        return items
    if re.fullmatch(r"[+-]?\d+", val.replace("_", "")):
        return int(val.replace("_", ""))
    if re.fullmatch(r"[+-]?\d+\.\d+", val.replace("_", "")):
        return float(val.replace("_", ""))
    raise ValueError(f"Unsupported TOML value: {raw!r}")


def parse_toml_fallback(text: str) -> dict[str, Any]:
    """Parse a clean subset of TOML (tables, strings, numbers, bools, arrays)."""
    root: dict[str, Any] = {}
    current_table: dict[str, Any] = root
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        cleaned = _strip_toml_comment(lines[idx]).strip()
        idx += 1
        if not cleaned:
            continue
        if cleaned.startswith("[") and cleaned.endswith("]") and not cleaned.startswith("[["):
            section_path = [part.strip().strip('"').strip("'") for part in cleaned[1:-1].split(".")]
            target = root
            for part in section_path:
                existing = target.get(part)
                if not isinstance(existing, dict):
                    existing = {}
                    target[part] = existing
                target = existing
            current_table = target
            continue
        if "=" not in cleaned:
            raise ValueError(f"Invalid TOML line: {cleaned!r}")
        key_part, val_part = cleaned.split("=", 1)
        key = key_part.strip().strip('"').strip("'")
        val_buf = val_part.strip()
        # Handle multiline arrays cleanly.
        while val_buf.startswith("[") and not val_buf.endswith("]") and idx < len(lines):
            next_cleaned = _strip_toml_comment(lines[idx]).strip()
            idx += 1
            if next_cleaned:
                val_buf = f"{val_buf} {next_cleaned}"
        current_table[key] = _parse_toml_value(val_buf)
    return root


def load_toml_text(text: str) -> dict[str, Any]:
    """Load TOML text using stdlib tomllib (3.11+) or the pure-Python fallback."""
    if _tomllib is not None:
        return dict(_tomllib.loads(text))
    return parse_toml_fallback(text)


def discover_config_file(start_dir: Path) -> Path | None:
    """Walk upward from start_dir looking for .sloplint.toml."""
    current = start_dir.resolve()
    if current.is_file():
        current = current.parent
    for directory in (current, *current.parents):
        candidate = directory / ".sloplint.toml"
        if candidate.is_file():
            return candidate
    return None


def _extract_settings_block(raw_data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Extract main settings and optional [rules] table from parsed TOML."""
    if isinstance(raw_data.get("slop_lint"), dict):
        settings = dict(raw_data["slop_lint"])
    elif isinstance(raw_data.get("tool"), dict) and isinstance(
        raw_data["tool"].get("slop_lint"), dict
    ):
        settings = dict(raw_data["tool"]["slop_lint"])
    else:
        settings = {k: v for k, v in raw_data.items() if k != "rules"}

    rules_table: dict[str, Any] = {}
    if isinstance(raw_data.get("rules"), dict):
        rules_table.update(raw_data["rules"])
    if isinstance(settings.get("rules"), dict):
        rules_table.update(settings["rules"])
    return settings, rules_table


def load_config(config_path: Path | None = None, search_dir: Path | None = None) -> Config:
    """Load configuration from an explicit or auto-discovered .sloplint.toml."""
    cfg = Config()
    resolved_path = config_path
    if resolved_path is None and search_dir is not None:
        resolved_path = discover_config_file(search_dir)

    if resolved_path is None:
        return cfg

    if not resolved_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {resolved_path}")

    raw_text = resolved_path.read_text(encoding="utf-8")
    raw_data = load_toml_text(raw_text)
    settings, rules_table = _extract_settings_block(raw_data)
    cfg.config_path = resolved_path

    if "format" in settings:
        fmt = str(settings["format"]).strip().lower()
        if fmt not in {"table", "json", "sarif"}:
            raise ValueError(f"Invalid format '{fmt}' in {resolved_path}")
        cfg.output_format = fmt

    if "severity" in settings:
        cfg.min_severity = Severity.from_str(str(settings["severity"]))

    if "fail_on" in settings:
        fail_on = str(settings["fail_on"]).strip().lower()
        if fail_on not in {"error", "warning", "none"}:
            raise ValueError(f"Invalid fail_on '{fail_on}' in {resolved_path}")
        cfg.fail_on = fail_on

    if "ignore_rules" in settings:
        raw_ignores = settings["ignore_rules"]
        if not isinstance(raw_ignores, list):
            raise ValueError(f"'ignore_rules' must be a list in {resolved_path}")
        for rule in raw_ignores:
            code = str(rule).strip().upper()
            if code not in RULES:
                raise ValueError(f"Unknown rule '{code}' in ignore_rules ({resolved_path})")
            cfg.ignore_rules.add(code)

    if "exclude" in settings:
        raw_excludes = settings["exclude"]
        if not isinstance(raw_excludes, list):
            raise ValueError(f"'exclude' must be a list in {resolved_path}")
        cfg.exclude = list(DEFAULT_EXCLUDES) + [str(item) for item in raw_excludes]

    if "known_third_party" in settings:
        raw_tp = settings["known_third_party"]
        if not isinstance(raw_tp, list):
            raise ValueError(f"'known_third_party' must be a list in {resolved_path}")
        cfg.known_third_party = {str(item).strip() for item in raw_tp if str(item).strip()}

    if "max_comment_ratio" in settings:
        ratio = float(settings["max_comment_ratio"])
        if ratio <= 0:
            raise ValueError(f"'max_comment_ratio' must be > 0 in {resolved_path}")
        cfg.max_comment_ratio = ratio

    if "min_code_lines" in settings:
        min_lines = int(settings["min_code_lines"])
        if min_lines < 1:
            raise ValueError(f"'min_code_lines' must be >= 1 in {resolved_path}")
        cfg.min_code_lines = min_lines

    for rule_key, sev_val in rules_table.items():
        code = str(rule_key).strip().upper()
        if code not in RULES:
            raise ValueError(f"Unknown rule '{code}' in [rules] ({resolved_path})")
        cfg.rule_severities[code] = Severity.from_str(str(sev_val))

    return cfg
