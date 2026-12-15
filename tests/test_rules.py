"""Unit tests covering SLOP001 through SLOP007 and inline suppressions."""

from __future__ import annotations

from pathlib import Path

from slop_lint import Config, Severity, scan_source


def _rule_ids(findings: list) -> list[str]:
    return [f.rule_id for f in findings]


def test_slop001_detects_placeholder_stubs_and_todo_comments() -> None:
    source = """
def stub_pass():
    pass

async def stub_ellipsis():
    ...

def stub_not_impl(x: int) -> int:
    '''Will do math later.'''
    raise NotImplementedError("implement me")

def real_fn(x: int) -> int:
    # TODO: optimize this loop
    return x + 1
"""
    findings = scan_source(source)
    slop1 = [f for f in findings if f.rule_id == "SLOP001"]
    assert len(slop1) == 4
    messages = " ".join(f.message for f in slop1)
    assert "stub_pass" in messages
    assert "stub_ellipsis" in messages
    assert "stub_not_impl" in messages
    assert "TODO" in messages


def test_slop001_exempts_abstractmethod_overload_and_protocol() -> None:
    source = """
from abc import ABC, abstractmethod
from typing import Protocol, overload

class BaseStore(ABC):
    @abstractmethod
    def fetch(self, key: str) -> bytes:
        raise NotImplementedError

class Serializer(Protocol):
    def dumps(self, obj: object) -> str:
        ...

@overload
def coerce(val: int) -> int: ...

@overload
def coerce(val: str) -> str: ...

def coerce(val: int | str) -> int | str:
    return val
"""
    findings = scan_source(source)
    assert "SLOP001" not in _rule_ids(findings)


def test_slop002_detects_silent_broad_except_and_allows_handled_cases() -> None:
    source = """
import logging

logger = logging.getLogger(__name__)

def bad_pass():
    try:
        return 1 / 0
    except Exception:
        pass

def bad_bare_return():
    try:
        return 1 / 0
    except BaseException:
        return

def bad_bare_except():
    try:
        return 1 / 0
    except:
        return None

def good_logged():
    try:
        return 1 / 0
    except Exception as exc:
        logger.warning("division failed: %s", exc)
        return 0

def good_specific():
    try:
        return int("abc")
    except ValueError:
        pass
"""
    findings = scan_source(source)
    slop2 = [f for f in findings if f.rule_id == "SLOP002"]
    assert len(slop2) == 3


def test_slop003_detects_tautological_assertions_and_assertion_free_tests(tmp_path: Path) -> None:
    source = """
def test_tautologies():
    x = 42
    assert True
    assert not False
    assert x == x
    assert isinstance(x, object)

def test_no_assertions():
    value = 1 + 2
    _ = str(value)

def test_valid_behavior():
    items = [1, 2, 3]
    assert len(items) == 3

def test_valid_pytest_raises():
    import pytest
    with pytest.raises(ZeroDivisionError):
        _ = 1 / 0

def test_side_effect_call_not_flagged():
    it = iter([1, 1])
    assert next(it) == next(it)
"""
    test_file = tmp_path / "test_sample.py"
    findings = scan_source(source, filename=test_file.name, file_path=test_file)
    slop3 = [f for f in findings if f.rule_id == "SLOP003"]
    # 4 tautologies + 1 assertion-free test
    assert len(slop3) == 5
    assert any("test_no_assertions" in f.message for f in slop3)


def test_slop005_detects_unreachable_code_and_duplicate_dict_keys() -> None:
    source = """
def compute(flag: bool) -> int:
    if flag:
        return 1
        x = 2
        y = 3
    raise ValueError("bad")
    return 0

MAPPING = {
    "alpha": 1,
    "beta": 2,
    "alpha": 3,
    1: "one",
    True: "collision",
}
"""
    findings = scan_source(source)
    slop5 = [f for f in findings if f.rule_id == "SLOP005"]
    assert len(slop5) == 4
    unreachable = [f for f in slop5 if "Unreachable" in f.message]
    duplicates = [f for f in slop5 if "Duplicate" in f.message]
    assert len(unreachable) == 2
    assert len(duplicates) == 2


def test_slop006_detects_comment_bloat_and_boilerplate_docstrings() -> None:
    source = """
def get_user_name(user_id: int) -> str:
    '''Get the user name for the given user id.'''
    return f"user-{user_id}"

def load_weighted_graph(path: str) -> dict[str, int]:
    '''Parse an adjacency list from disk and normalize edge weights to integers.'''
    # Set up map
    graph: dict[str, int] = {}
    # Assign key a
    graph["a"] = 1
    # Assign key b
    graph["b"] = 2
    # Assign key c
    graph["c"] = 3
    # Assign key d
    graph["d"] = 4
    # Return the graph
    return graph
"""
    cfg = Config(min_code_lines=100)  # exercise function-level comment bloat + docstring check
    findings = scan_source(source, config=cfg)
    slop6 = [f for f in findings if f.rule_id == "SLOP006"]
    assert len(slop6) == 2
    assert any("Boilerplate docstring" in f.message for f in slop6)
    assert any("excessive comment narration" in f.message for f in slop6)


def test_slop006_file_level_comment_ratio() -> None:
    lines = ["def tally(n: int) -> int:"]
    for i in range(10):
        lines.append(f"    # Step {i}: increment running total")
        lines.append(f"    v_{i} = n + {i}")
    lines.append("    return v_9")
    source = "\n".join(lines) + "\n"
    findings = scan_source(source)
    slop6 = [f for f in findings if f.rule_id == "SLOP006"]
    assert len(slop6) == 1
    assert "comment-to-code ratio" in slop6[0].message


def test_slop007_detects_placeholder_keys_and_urls_but_skips_docstrings() -> None:
    prefix = "sk-proj-"
    fake_key = prefix + "abc1234567890"
    placeholder_url = "https://" + "api.example.com/v1/items"
    source = f'''
"""Usage docs may mention {placeholder_url} safely."""

API_KEY = "{fake_key}"
TOKEN = "YOUR_API_KEY"
ENDPOINT = "{placeholder_url}"
REAL_HOST = "https://registry.pypi.org/simple/"
'''
    findings = scan_source(source)
    slop7 = [f for f in findings if f.rule_id == "SLOP007"]
    assert len(slop7) == 3
    assert all(f.severity is Severity.ERROR for f in slop7)


def test_inline_suppression_and_syntax_error_resilience() -> None:
    suppressed = """
def intentional_hook():  # slop-lint: disable=SLOP001
    pass

def swallow():
    try:
        return 1
    except Exception:  # noqa: SLOP002
        pass
"""
    assert scan_source(suppressed) == []

    malformed = "def broken(:\n    return 1\n"
    findings = scan_source(malformed, filename="broken.py")
    assert len(findings) == 1
    assert findings[0].rule_id == "SLOP001"
    assert "SyntaxError" in findings[0].message
