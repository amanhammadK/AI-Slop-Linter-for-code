"""AST and token-based static analysis engine for slop_lint (SLOP001-SLOP007)."""

from __future__ import annotations

import ast
import fnmatch
import io
import re
import tokenize
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from slop_lint.config import Config
from slop_lint.imports import ImportEnvironment
from slop_lint.models import RULES, Finding, ScanResult

# Inline suppression comment patterns:
#   # slop-lint: disable=SLOP001,SLOP002
#   # noqa: SLOP001
_INLINE_DISABLE_RE = re.compile(
    r"#\s*(?:slop-lint\s*:\s*disable\s*=\s*|noqa\s*:\s*)([A-Za-z0-9_,\s-]+)",
    re.IGNORECASE,
)

# SLOP001 unfinished comment markers
_TODO_MARKER_RE = re.compile(r"\b(?:TODO|FIXME|XXX)\b(?:\s*[:(\-]|\s+\S|$)")
_PLACEHOLDER_COMMENT_RE = re.compile(
    r"(?:\bPLACEHOLDER\b|"
    r"(?i:^placeholder(?:\s*[:\-]|\s+(?:implementation|code|body|stub|only|here)\b|$))|"
    r"(?i:\b(?:your code here|implement (?:this|here|me|later)|"
    r"rest of (?:the )?(?:code|implementation|logic)|add implementation here)\b))"
)

# Directive comments excluded from comment-bloat calculations and SLOP001 checks
_DIRECTIVE_COMMENT_RE = re.compile(
    r"^#\s*(?:!|-\*-|coding[:=]|type:\s*ignore|noqa|pragma:|pylint:|ruff:|fmt:|"
    r"mypy:|pyright:|slop-lint:|copyright\b|spdx-license-identifier:)",
    re.IGNORECASE,
)

# SLOP007 placeholder secrets & URLs
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hardcoded or placeholder API key",
        re.compile(
            r"(?:\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_.*-]{3,}|"
            r"\b(?:pk|rk)_(?:live|test)_[A-Za-z0-9_.*-]{4,}|"
            r"\bghp_[A-Za-z0-9]{16,}|"
            r"\bAIza[A-Za-z0-9_-]{20,}|"
            r"\bAKIA[0-9A-Z]{16}\b)"
        ),
    ),
    (
        "placeholder credential token",
        re.compile(
            r"(?i)(?:\b(?:your[-_ ]api[-_ ]key|your[-_ ]secret(?:[-_ ]key)?|"
            r"your[-_ ]token|your[-_ ]password|api[-_ ]key[-_ ]here|"
            r"secret[-_ ]key[-_ ]here|token[-_ ]here|insert[-_ ](?:api[-_ ])?key[-_ ]here|"
            r"replace[-_ ]me|changeme|placeholder[-_ ]key|dummy[-_ ]api[-_ ]key)\b|"
            r"<your[-_ ][a-z0-9_-]+>)"
        ),
    ),
    (
        "placeholder URL",
        re.compile(
            r"(?i)https?://(?:"
            r"(?:[a-z0-9-]+\.)?example\.(?:com|org|net)|"
            r"(?:[a-z0-9-]+\.)?your[-_]?(?:domain|api|service|app|company|endpoint)\.(?:com|io|org|net)|"
            r"placeholder\.(?:com|io|dev|org)"
            r")(?:[:/?#]|$)"
        ),
    ),
)

# SLOP006 docstring filler vocabulary
_DOCSTRING_FILLER: frozenset[str] = frozenset(
    {
        "a",
        "accept",
        "accepts",
        "an",
        "and",
        "are",
        "arg",
        "args",
        "argument",
        "arguments",
        "as",
        "associated",
        "at",
        "be",
        "bool",
        "boolean",
        "build",
        "builds",
        "by",
        "calculate",
        "calculates",
        "can",
        "check",
        "checks",
        "compute",
        "computes",
        "corresponding",
        "create",
        "creates",
        "current",
        "data",
        "delete",
        "deletes",
        "dict",
        "dictionary",
        "do",
        "does",
        "execute",
        "executes",
        "fetch",
        "fetches",
        "float",
        "for",
        "format",
        "formats",
        "from",
        "func",
        "function",
        "get",
        "gets",
        "given",
        "handle",
        "handles",
        "helper",
        "in",
        "init",
        "initialize",
        "initializes",
        "input",
        "inputs",
        "instance",
        "int",
        "integer",
        "into",
        "is",
        "it",
        "its",
        "list",
        "load",
        "loads",
        "method",
        "new",
        "none",
        "number",
        "obj",
        "object",
        "of",
        "on",
        "optional",
        "or",
        "output",
        "outputs",
        "param",
        "parameter",
        "parameters",
        "params",
        "parse",
        "parses",
        "passed",
        "perform",
        "performs",
        "process",
        "processes",
        "provided",
        "remove",
        "removes",
        "result",
        "results",
        "retrieve",
        "retrieves",
        "return",
        "returned",
        "returns",
        "run",
        "runs",
        "save",
        "saves",
        "set",
        "sets",
        "specified",
        "str",
        "string",
        "take",
        "takes",
        "that",
        "the",
        "their",
        "these",
        "this",
        "those",
        "to",
        "tuple",
        "update",
        "updates",
        "used",
        "using",
        "utility",
        "validate",
        "validates",
        "value",
        "values",
        "which",
        "will",
        "with",
    }
)

_PYTEST_ASSERT_ATTRS: frozenset[str] = frozenset(
    {
        "raises",
        "warns",
        "deprecated_call",
        "fail",
        "skip",
        "xfail",
    }
)

_UNITTEST_ASSERT_FUNCS: frozenset[str] = frozenset(
    {
        "fail",
        "skipTest",
    }
)


def _extract_inline_suppressions(source: str) -> dict[int, set[str]]:
    """Map 1-based line numbers to sets of suppressed rule IDs (or '*' for all)."""
    suppressions: dict[int, set[str]] = {}
    for line_no, line in enumerate(source.splitlines(), start=1):
        match = _INLINE_DISABLE_RE.search(line)
        if not match:
            continue
        raw_codes = [token.strip().upper() for token in re.split(r"[,\s]+", match.group(1))]
        codes = {c for c in raw_codes if c in RULES or c == "ALL"}
        if codes:
            suppressions[line_no] = codes
    return suppressions


def _get_snippet(lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def _decorator_name(node: ast.expr) -> str:
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _decorator_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_abstract_or_overload(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        name = _decorator_name(dec)
        leaf = name.rsplit(".", 1)[-1]
        if leaf in {"abstractmethod", "overload"}:
            return True
    return False


def _is_protocol_class(node: ast.ClassDef) -> bool:
    for base in node.bases:
        name = _decorator_name(base)
        leaf = name.rsplit(".", 1)[-1]
        if leaf == "Protocol":
            return True
    return False


def _strip_docstring(body: list[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


def _is_stub_statement(stmt: ast.stmt) -> str | None:
    if isinstance(stmt, ast.Pass):
        return "pass"
    if (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and stmt.value.value is Ellipsis
    ):
        return "..."
    if isinstance(stmt, ast.Raise) and stmt.exc is not None:
        exc = stmt.exc
        if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
            return "raise NotImplementedError"
        if (
            isinstance(exc, ast.Call)
            and isinstance(exc.func, ast.Name)
            and exc.func.id == "NotImplementedError"
        ):
            return "raise NotImplementedError(...)"
        if isinstance(exc, ast.Attribute) and exc.attr == "NotImplementedError":
            return "raise NotImplementedError"
        if (
            isinstance(exc, ast.Call)
            and isinstance(exc.func, ast.Attribute)
            and exc.func.attr == "NotImplementedError"
        ):
            return "raise NotImplementedError(...)"
    return None


def _is_broad_exception_type(exc_type: ast.expr | None) -> str | None:
    if exc_type is None:
        return "bare except"
    if isinstance(exc_type, ast.Name) and exc_type.id in {"Exception", "BaseException"}:
        return f"except {exc_type.id}"
    if isinstance(exc_type, ast.Attribute) and exc_type.attr in {"Exception", "BaseException"}:
        return f"except {exc_type.attr}"
    if isinstance(exc_type, ast.Tuple):
        for elt in exc_type.elts:
            found = _is_broad_exception_type(elt)
            if found is not None:
                return found
    return None


def _is_silent_except_body(body: list[ast.stmt]) -> str | None:
    effective = _strip_docstring(body)
    if not effective:
        return "empty handler"
    reasons: list[str] = []
    for stmt in effective:
        if isinstance(stmt, ast.Pass):
            reasons.append("pass")
        elif (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and stmt.value.value is Ellipsis
        ):
            reasons.append("...")
        elif isinstance(stmt, ast.Return) and (
            stmt.value is None
            or (isinstance(stmt.value, ast.Constant) and stmt.value.value is None)
        ):
            reasons.append("bare return" if stmt.value is None else "return None")
        else:
            return None
    return reasons[0] if reasons else None


def _contains_call(node: ast.AST) -> bool:
    return any(isinstance(sub, ast.Call) for sub in ast.walk(node))


def _tautological_assert_reason(test_expr: ast.expr) -> str | None:
    if isinstance(test_expr, ast.Constant) and bool(test_expr.value):
        return f"Assertion on truthy constant ({test_expr.value!r}) always passes"

    if isinstance(test_expr, ast.UnaryOp) and isinstance(test_expr.op, ast.Not):
        operand = test_expr.operand
        if isinstance(operand, ast.Constant) and not bool(operand.value):
            return f"Assertion 'not {operand.value!r}' always passes"

    if isinstance(test_expr, ast.BoolOp) and isinstance(test_expr.op, ast.Or):
        for val in test_expr.values:
            if isinstance(val, ast.Constant) and bool(val.value):
                return "Assertion with truthy 'or' operand always passes"

    if isinstance(test_expr, ast.Compare) and len(test_expr.ops) == 1:
        op = test_expr.ops[0]
        left = test_expr.left
        right = test_expr.comparators[0]
        if (
            isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE))
            and not _contains_call(left)
            and not _contains_call(right)
            and ast.dump(left, include_attributes=False)
            == ast.dump(right, include_attributes=False)
        ):
            return "Self-comparison assertion always evaluates to True"
        if (
            isinstance(op, ast.NotEq)
            and isinstance(left, ast.Constant)
            and isinstance(right, ast.Constant)
            and left.value != right.value
        ):
            return "Constant inequality assertion always passes"

    if (
        isinstance(test_expr, ast.Call)
        and isinstance(test_expr.func, ast.Name)
        and test_expr.func.id == "isinstance"
        and len(test_expr.args) == 2
        and isinstance(test_expr.args[1], ast.Name)
        and test_expr.args[1].id == "object"
    ):
        return "isinstance(..., object) is always True in Python"

    return None


def _function_has_assertion(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for node in ast.walk(func):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Call):
            callee = node.func
            if isinstance(callee, ast.Name):
                low = callee.id.lower()
                if low.startswith("assert") or low.startswith("_assert"):
                    return True
                if callee.id in _UNITTEST_ASSERT_FUNCS:
                    return True
            elif isinstance(callee, ast.Attribute):
                attr = callee.attr
                low = attr.lower()
                if low.startswith("assert") or low.startswith("_assert"):
                    return True
                if attr in _UNITTEST_ASSERT_FUNCS:
                    return True
                if (
                    attr in _PYTEST_ASSERT_ATTRS
                    and isinstance(callee.value, ast.Name)
                    and callee.value.id == "pytest"
                ):
                    return True
    return False


def _is_test_file(path: Path | None) -> bool:
    if path is None:
        return False
    name = path.name
    if name.startswith("test_") or name.endswith("_test.py"):
        return True
    return any(part.lower() in {"tests", "test"} for part in path.parts)


def _catches_import_error(handlers: list[ast.ExceptHandler]) -> bool:
    for handler in handlers:
        exc = handler.type
        if exc is None:
            return True
        names: list[str] = []
        if isinstance(exc, ast.Name):
            names.append(exc.id)
        elif isinstance(exc, ast.Attribute):
            names.append(exc.attr)
        elif isinstance(exc, ast.Tuple):
            for elt in exc.elts:
                if isinstance(elt, ast.Name):
                    names.append(elt.id)
                elif isinstance(elt, ast.Attribute):
                    names.append(elt.attr)
        if any(n in {"ImportError", "ModuleNotFoundError", "Exception"} for n in names):
            return True
    return False


def _extract_literal_dict_key(node: ast.expr) -> tuple[str, Any] | None:
    """Return a canonical comparable representation for hashable AST literal keys."""
    if isinstance(node, ast.Constant):
        val = node.value
        if isinstance(val, (bool, int, float)):
            # In Python dicts, True == 1 == 1.0 and False == 0 == 0.0 collide.
            return (
                "num",
                float(val) if isinstance(val, float) and not val.is_integer() else int(val),
            )
        if isinstance(val, (str, bytes)) or val is None:
            return (type(val).__name__, val)
        return None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)):
            num = -node.operand.value if isinstance(node.op, ast.USub) else +node.operand.value
            return (
                "num",
                float(num) if isinstance(num, float) and not num.is_integer() else int(num),
            )
        return None
    if isinstance(node, ast.Tuple):
        parts: list[tuple[str, Any]] = []
        for elt in node.elts:
            sub = _extract_literal_dict_key(elt)
            if sub is None:
                return None
            parts.append(sub)
        return ("tuple", tuple(parts))
    return None


def _split_identifier_words(name: str) -> set[str]:
    """Split snake_case and CamelCase identifiers into lowercase word tokens."""
    # Insert boundary between lower->upper and acronym->word
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    spaced = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", spaced)
    raw_words = re.findall(r"[A-Za-z]+", spaced.lower())
    result: set[str] = set()
    for word in raw_words:
        if len(word) >= 2:
            result.add(word)
            result.add(_simple_stem(word))
    return result


def _simple_stem(word: str) -> str:
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 4 and word.endswith("ing"):
        return word[:-3]
    if len(word) > 3 and word.endswith("es"):
        return word[:-2]
    if len(word) > 3 and word.endswith("ed"):
        return word[:-2]
    if len(word) > 3 and word.endswith("s"):
        return word[:-1]
    return word


def _annotation_words(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    words: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            words.update(_split_identifier_words(sub.id))
        elif isinstance(sub, ast.Attribute):
            words.update(_split_identifier_words(sub.attr))
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            words.update(_split_identifier_words(sub.value))
    return words


def _is_boilerplate_docstring(func: ast.FunctionDef | ast.AsyncFunctionDef, docstring: str) -> bool:
    """Return True if a docstring merely restates the function signature with filler words."""
    non_empty_lines = [line.strip() for line in docstring.splitlines() if line.strip()]
    if not non_empty_lines:
        return False

    words = re.findall(r"[A-Za-z]{2,}", docstring.lower())
    if len(words) < 3:
        return False

    # Collect identifier vocabulary from function name, parameters, and type annotations.
    known_words: set[str] = set(_DOCSTRING_FILLER)
    known_words.update(_split_identifier_words(func.name))
    all_args = [
        *func.args.posonlyargs,
        *func.args.args,
        *func.args.kwonlyargs,
    ]
    if func.args.vararg is not None:
        all_args.append(func.args.vararg)
    if func.args.kwarg is not None:
        all_args.append(func.args.kwarg)
    for arg in all_args:
        if arg.arg not in {"self", "cls"}:
            known_words.update(_split_identifier_words(arg.arg))
        known_words.update(_annotation_words(arg.annotation))
    known_words.update(_annotation_words(func.returns))

    novel_words = [w for w in words if w not in known_words and _simple_stem(w) not in known_words]
    return len(novel_words) == 0


def _collect_docstring_nodes(tree: ast.AST) -> set[int]:
    """Return object ids of ast.Constant nodes that serve as module/class/function docstrings."""
    doc_ids: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        ):
            doc_ids.add(id(node.body[0].value))
    return doc_ids


def _collect_regex_pattern_nodes(tree: ast.AST) -> set[int]:
    """Return object ids of string constants passed directly to re.compile()."""
    pattern_ids: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "compile"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
            and node.args
        ):
            for sub in ast.walk(node.args[0]):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    pattern_ids.add(id(sub))
    return pattern_ids


def _collect_docstring_lines(tree: ast.AST) -> set[int]:
    """Return all 1-based line numbers occupied by docstrings."""
    lines: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        ):
            expr = node.body[0]
            end = expr.end_lineno or expr.lineno
            lines.update(range(expr.lineno, end + 1))
    return lines


def _tokenize_lines(
    source: str, docstring_lines: set[int]
) -> tuple[list[tuple[int, int, str]], set[int], set[int]]:
    """Return (comments, pure_comment_lines, code_lines) via stdlib tokenize."""
    comments: list[tuple[int, int, str]] = []
    comment_lines: set[int] = set()
    code_lines: set[int] = set()
    ignored_tokens = {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENDMARKER,
        tokenize.ENCODING,
    }
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError):
        return comments, comment_lines, code_lines

    for tok in tokens:
        start_line, start_col = tok.start
        end_line, _ = tok.end
        if tok.type == tokenize.COMMENT:
            comments.append((start_line, start_col + 1, tok.string))
            if not _DIRECTIVE_COMMENT_RE.match(tok.string):
                comment_lines.add(start_line)
        elif tok.type not in ignored_tokens:
            for ln in range(start_line, end_line + 1):
                if ln not in docstring_lines:
                    code_lines.add(ln)

    # Pure comment lines (exclude inline end-of-line comments from bloat ratio numerator
    # unless needed; actually counting all non-directive comment lines vs code lines is clean
    # and catches inline narration too). Let's keep pure_comment_lines for top-header filtering.
    return comments, comment_lines, code_lines


class _FileAnalyzer:
    """Runs SLOP001-SLOP007 against a single parsed Python module."""

    def __init__(
        self,
        source: str,
        display_path: str,
        file_path: Path | None,
        config: Config,
        import_env: ImportEnvironment,
    ) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.display_path = display_path
        self.file_path = file_path
        self.config = config
        self.import_env = import_env
        self.suppressions = _extract_inline_suppressions(source)
        self.findings: list[Finding] = []

    def _emit(
        self,
        rule_id: str,
        line: int,
        column: int,
        message: str,
        end_line: int | None = None,
        end_column: int | None = None,
    ) -> None:
        if not self.config.is_rule_enabled(rule_id):
            return
        check_lines = {line}
        if end_line is not None:
            check_lines.add(end_line)
        for ln in check_lines:
            line_suppressed = self.suppressions.get(ln)
            if line_suppressed and (rule_id in line_suppressed or "ALL" in line_suppressed):
                return
        severity = self.config.effective_severity(rule_id)
        if severity.rank < self.config.min_severity.rank:
            return
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                path=self.display_path,
                line=line,
                column=max(column, 1),
                end_line=end_line,
                end_column=end_column,
                message=message,
                snippet=_get_snippet(self.lines, line),
            )
        )

    def analyze(self) -> list[Finding]:
        """Parse and inspect the source file across all enabled rules."""
        try:
            tree = ast.parse(self.source, filename=self.display_path)
        except SyntaxError as exc:
            line = exc.lineno or 1
            col = exc.offset or 1
            self._emit(
                "SLOP001",
                line,
                col,
                f"SyntaxError prevents full AST analysis: {exc.msg}",
            )
            return self.findings

        docstring_node_ids = _collect_docstring_nodes(tree)
        regex_node_ids = _collect_regex_pattern_nodes(tree)
        docstring_lines = _collect_docstring_lines(tree)
        comments, comment_lines, code_lines = _tokenize_lines(self.source, docstring_lines)

        self._check_comments(comments, comment_lines, code_lines, tree)
        self._walk_block(tree.body, in_protocol=False, in_optional_import_try=False)
        self._check_dict_duplicates_and_secrets(tree, docstring_node_ids | regex_node_ids)

        self.findings.sort(key=lambda f: (f.line, f.column, f.rule_id))
        return self.findings

    def _check_comments(
        self,
        comments: list[tuple[int, int, str]],
        comment_lines: set[int],
        code_lines: set[int],
        tree: ast.Module,
    ) -> None:
        # SLOP001: unfinished task and omission comments
        for line_no, col_no, text in comments:
            if _DIRECTIVE_COMMENT_RE.match(text):
                continue
            body = text.lstrip("#").strip()
            if _TODO_MARKER_RE.search(body) or _PLACEHOLDER_COMMENT_RE.search(body):
                self._emit(
                    "SLOP001",
                    line_no,
                    col_no,
                    f"Placeholder or unfinished marker in comment: '{body[:60]}'",
                )

        # SLOP006: Comment-to-code bloat at file level and function level
        # Exclude contiguous top-of-file license/module comment banner before first code line.
        first_code_line = min(code_lines) if code_lines else 0
        non_header_comments = {ln for ln in comment_lines if ln >= first_code_line}

        file_flagged = False
        if len(code_lines) >= self.config.min_code_lines and non_header_comments:
            ratio = len(non_header_comments) / len(code_lines)
            if ratio > self.config.max_comment_ratio:
                file_flagged = True
                first_comment = min(non_header_comments)
                self._emit(
                    "SLOP006",
                    first_comment,
                    1,
                    (
                        f"Excessive comment-to-code ratio ({len(non_header_comments)} comments "
                        f"for {len(code_lines)} code lines, ratio {ratio:.2f} > "
                        f"{self.config.max_comment_ratio:.2f})"
                    ),
                )

        if not file_flagged:
            func_threshold = max(self.config.max_comment_ratio, 0.75)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    end_line = node.end_lineno or node.lineno
                    func_code = {ln for ln in code_lines if node.lineno < ln <= end_line}
                    func_comments = {
                        ln for ln in non_header_comments if node.lineno < ln <= end_line
                    }
                    if len(func_code) >= 5 and len(func_comments) >= 4:
                        ratio = len(func_comments) / len(func_code)
                        if ratio > func_threshold:
                            self._emit(
                                "SLOP006",
                                node.lineno,
                                node.col_offset + 1,
                                (
                                    f"Function '{node.name}' has excessive comment narration "
                                    f"({len(func_comments)} comments for {len(func_code)} code "
                                    f"lines, ratio {ratio:.2f})"
                                ),
                            )

    def _walk_block(
        self,
        stmts: list[ast.stmt],
        *,
        in_protocol: bool,
        in_optional_import_try: bool,
    ) -> None:
        terminated_by: str | None = None
        reported_dead = False

        for stmt in stmts:
            # SLOP005: unreachable statements after return / raise / break / continue
            if terminated_by is not None and not reported_dead:
                self._emit(
                    "SLOP005",
                    stmt.lineno,
                    stmt.col_offset + 1,
                    f"Unreachable code after '{terminated_by}' statement",
                    end_line=stmt.end_lineno,
                    end_column=(stmt.end_col_offset + 1) if stmt.end_col_offset else None,
                )
                reported_dead = True

            self._inspect_statement(
                stmt,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )

            if terminated_by is None:
                if isinstance(stmt, ast.Return):
                    terminated_by = "return"
                elif isinstance(stmt, ast.Raise):
                    terminated_by = "raise"
                elif isinstance(stmt, ast.Break):
                    terminated_by = "break"
                elif isinstance(stmt, ast.Continue):
                    terminated_by = "continue"

    def _inspect_statement(
        self,
        stmt: ast.stmt,
        *,
        in_protocol: bool,
        in_optional_import_try: bool,
    ) -> None:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._check_function(stmt, in_protocol=in_protocol)
            self._walk_block(
                stmt.body,
                in_protocol=False,
                in_optional_import_try=in_optional_import_try,
            )
            return

        if isinstance(stmt, ast.ClassDef):
            is_proto = _is_protocol_class(stmt)
            self._walk_block(
                stmt.body,
                in_protocol=is_proto,
                in_optional_import_try=in_optional_import_try,
            )
            return

        if isinstance(stmt, ast.Try):
            optional_try = in_optional_import_try or _catches_import_error(stmt.handlers)
            self._walk_block(
                stmt.body,
                in_protocol=in_protocol,
                in_optional_import_try=optional_try,
            )
            for handler in stmt.handlers:
                self._check_except_handler(handler)
                self._walk_block(
                    handler.body,
                    in_protocol=in_protocol,
                    in_optional_import_try=in_optional_import_try,
                )
            self._walk_block(
                stmt.orelse,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )
            self._walk_block(
                stmt.finalbody,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )
            return

        if isinstance(stmt, ast.If):
            self._walk_block(
                stmt.body,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )
            self._walk_block(
                stmt.orelse,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )
            return

        if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
            self._walk_block(
                stmt.body,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )
            self._walk_block(
                stmt.orelse,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )
            return

        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            self._walk_block(
                stmt.body,
                in_protocol=in_protocol,
                in_optional_import_try=in_optional_import_try,
            )
            return

        if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
            for case in stmt.cases:
                self._walk_block(
                    case.body,
                    in_protocol=in_protocol,
                    in_optional_import_try=in_optional_import_try,
                )
            return

        if isinstance(stmt, ast.Assert):
            reason = _tautological_assert_reason(stmt.test)
            if reason is not None:
                self._emit(
                    "SLOP003",
                    stmt.lineno,
                    stmt.col_offset + 1,
                    reason,
                    end_line=stmt.end_lineno,
                    end_column=(stmt.end_col_offset + 1) if stmt.end_col_offset else None,
                )
            return

        if isinstance(stmt, ast.Import) and not in_optional_import_try:
            for alias in stmt.names:
                err = self.import_env.check_import(alias.name, file_path=self.file_path)
                if err is not None:
                    self._emit(
                        "SLOP004",
                        stmt.lineno,
                        stmt.col_offset + 1,
                        err,
                        end_line=stmt.end_lineno,
                        end_column=(stmt.end_col_offset + 1) if stmt.end_col_offset else None,
                    )
            return

        if isinstance(stmt, ast.ImportFrom) and not in_optional_import_try:
            names = [alias.name for alias in stmt.names]
            errors = self.import_env.check_import_from(
                stmt.module, stmt.level, names, file_path=self.file_path
            )
            for err in errors:
                self._emit(
                    "SLOP004",
                    stmt.lineno,
                    stmt.col_offset + 1,
                    err,
                    end_line=stmt.end_lineno,
                    end_column=(stmt.end_col_offset + 1) if stmt.end_col_offset else None,
                )

    def _check_function(
        self, func: ast.FunctionDef | ast.AsyncFunctionDef, *, in_protocol: bool
    ) -> None:
        # SLOP001: placeholder function stub
        is_stub = False
        if not in_protocol and not _is_abstract_or_overload(func):
            effective_body = _strip_docstring(func.body)
            if not effective_body:
                is_stub = True
                self._emit(
                    "SLOP001",
                    func.lineno,
                    func.col_offset + 1,
                    f"Function '{func.name}' has a docstring-only placeholder body",
                )
            else:
                stub_reasons = [_is_stub_statement(s) for s in effective_body]
                if all(reason is not None for reason in stub_reasons):
                    is_stub = True
                    kind = stub_reasons[0]
                    self._emit(
                        "SLOP001",
                        func.lineno,
                        func.col_offset + 1,
                        f"Function '{func.name}' is an unimplemented stub ({kind})",
                    )

        # SLOP003: test function with zero assertions
        if (
            func.name.startswith("test_")
            and not is_stub
            and (_is_test_file(self.file_path) or self.file_path is None)
            and not _function_has_assertion(func)
        ):
            self._emit(
                "SLOP003",
                func.lineno,
                func.col_offset + 1,
                f"Test function '{func.name}' contains no assertions",
            )

        # SLOP006: boilerplate docstring merely restating function signature
        if (
            func.body
            and isinstance(func.body[0], ast.Expr)
            and isinstance(func.body[0].value, ast.Constant)
            and isinstance(func.body[0].value.value, str)
        ):
            docstring = func.body[0].value.value
            if _is_boilerplate_docstring(func, docstring):
                doc_node = func.body[0]
                self._emit(
                    "SLOP006",
                    doc_node.lineno,
                    doc_node.col_offset + 1,
                    f"Boilerplate docstring on '{func.name}' merely restates its signature",
                    end_line=doc_node.end_lineno,
                    end_column=(doc_node.end_col_offset + 1) if doc_node.end_col_offset else None,
                )

    def _check_except_handler(self, handler: ast.ExceptHandler) -> None:
        broad = _is_broad_exception_type(handler.type)
        if broad is None:
            return
        silent = _is_silent_except_body(handler.body)
        if silent is None:
            return
        self._emit(
            "SLOP002",
            handler.lineno,
            handler.col_offset + 1,
            f"Broad exception handler ({broad}) silently swallows errors via '{silent}'",
            end_line=handler.end_lineno,
            end_column=(handler.end_col_offset + 1) if handler.end_col_offset else None,
        )

    def _check_dict_duplicates_and_secrets(
        self, tree: ast.AST, docstring_node_ids: set[int]
    ) -> None:
        for node in ast.walk(tree):
            # SLOP005: duplicate literal keys in dict
            if isinstance(node, ast.Dict):
                seen_keys: dict[tuple[str, Any], int] = {}
                for key_node in node.keys:
                    if key_node is None:
                        continue
                    canonical = _extract_literal_dict_key(key_node)
                    if canonical is None:
                        continue
                    if canonical in seen_keys:
                        first_line = seen_keys[canonical]
                        self._emit(
                            "SLOP005",
                            key_node.lineno,
                            key_node.col_offset + 1,
                            (
                                f"Duplicate dictionary key {ast.unparse(key_node)} "
                                f"(first defined on line {first_line})"
                            ),
                            end_line=key_node.end_lineno,
                            end_column=(key_node.end_col_offset + 1)
                            if key_node.end_col_offset
                            else None,
                        )
                    else:
                        seen_keys[canonical] = key_node.lineno

            # SLOP007: hardcoded placeholder API keys, credentials, or URLs
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if id(node) in docstring_node_ids:
                    continue
                val = node.value
                if len(val) < 4:
                    continue
                for label, pattern in _SECRET_PATTERNS:
                    match = pattern.search(val)
                    if match:
                        preview = match.group(0)
                        if len(preview) > 24:
                            preview = preview[:21] + "..."
                        self._emit(
                            "SLOP007",
                            node.lineno,
                            node.col_offset + 1,
                            f"Detected {label} in string literal ('{preview}')",
                            end_line=node.end_lineno,
                            end_column=(node.end_col_offset + 1) if node.end_col_offset else None,
                        )
                        break


def _is_excluded(path: Path, root: Path, patterns: Iterable[str]) -> bool:
    try:
        rel = path.resolve().relative_to(root.resolve())
        rel_posix = rel.as_posix()
        parts = rel.parts
    except ValueError:
        rel_posix = path.as_posix()
        parts = path.parts

    for pattern in patterns:
        norm = pattern.rstrip("/")
        if norm in parts:
            return True
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(path.name, pattern):
            return True
    return False


def collect_python_files(paths: Iterable[Path], config: Config, base_root: Path) -> list[Path]:
    """Expand file and directory paths into a sorted list of non-excluded .py files."""
    collected: list[Path] = []
    seen: set[Path] = set()

    for raw_path in paths:
        target = raw_path.resolve()
        if target.is_file():
            if target.suffix == ".py" and target not in seen:
                seen.add(target)
                collected.append(target)
        elif target.is_dir():
            for py_file in sorted(target.rglob("*.py")):
                if _is_excluded(py_file, base_root, config.exclude):
                    continue
                resolved = py_file.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    collected.append(resolved)
    return collected


def scan_source(
    source: str,
    *,
    filename: str = "<string>",
    file_path: Path | None = None,
    config: Config | None = None,
    import_env: ImportEnvironment | None = None,
    allowed_lines: set[int] | None = None,
) -> list[Finding]:
    """Analyze Python source text and return sorted findings."""
    cfg = config if config is not None else Config()
    env = (
        import_env
        if import_env is not None
        else ImportEnvironment.for_root(
            file_path.resolve().parent if file_path is not None else Path.cwd(),
            known_third_party=cfg.known_third_party,
        )
    )
    analyzer = _FileAnalyzer(
        source=source,
        display_path=filename,
        file_path=file_path,
        config=cfg,
        import_env=env,
    )
    findings = analyzer.analyze()
    if allowed_lines is not None:
        findings = [f for f in findings if f.line in allowed_lines]
    return findings


def scan_file(
    file_path: Path,
    *,
    config: Config | None = None,
    import_env: ImportEnvironment | None = None,
    display_root: Path | None = None,
    allowed_lines: set[int] | None = None,
    source_override: str | None = None,
) -> list[Finding]:
    """Read and analyze a single Python file."""
    resolved = file_path.resolve()
    source = (
        source_override
        if source_override is not None
        else resolved.read_text(encoding="utf-8", errors="replace")
    )
    if display_root is not None:
        try:
            display = resolved.relative_to(display_root.resolve()).as_posix()
        except ValueError:
            display = resolved.as_posix()
    else:
        display = resolved.as_posix()

    return scan_source(
        source,
        filename=display,
        file_path=resolved,
        config=config,
        import_env=import_env,
        allowed_lines=allowed_lines,
    )


def scan_paths(
    paths: Iterable[Path],
    *,
    config: Config | None = None,
    repo_root: Path | None = None,
    line_filters: dict[Path, set[int]] | None = None,
    source_overrides: dict[Path, str] | None = None,
) -> ScanResult:
    """Scan one or more files or directories and return a ScanResult."""
    cfg = config if config is not None else Config()
    path_list = list(paths)
    if repo_root is not None:
        root = repo_root.resolve()
    elif len(path_list) == 1 and path_list[0].is_dir():
        root = path_list[0].resolve()
    else:
        root = Path.cwd().resolve()

    import_env = ImportEnvironment.for_root(root, known_third_party=cfg.known_third_party)
    files = collect_python_files(path_list, cfg, root)
    result = ScanResult()

    for py_file in files:
        resolved = py_file.resolve()
        override = source_overrides.get(resolved) if source_overrides else None
        allowed = line_filters.get(resolved) if line_filters else None
        try:
            file_findings = scan_file(
                resolved,
                config=cfg,
                import_env=import_env,
                display_root=root,
                allowed_lines=allowed,
                source_override=override,
            )
        except OSError as exc:
            result.errors.append(f"Failed to read {resolved}: {exc}")
            continue
        result.files_scanned += 1
        result.findings.extend(file_findings)

    result.findings.sort(key=lambda f: (f.path, f.line, f.column, f.rule_id))
    return result
