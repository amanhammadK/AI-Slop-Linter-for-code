# AI-Slop-Linter-for-code (`slop-lint`)

AST-based static analyzer for Python 3.10+ repositories that detects common LLM-generated code defects: unimplemented stubs, silently swallowed exceptions, tautological or assertion-free tests, hallucinated imports, unreachable dead code, duplicate dictionary keys, narrative comment bloat, boilerplate docstrings, and hardcoded placeholder secrets or URLs.

Zero third-party runtime dependencies. Runs anywhere Python 3.10+ is installed and emits aligned ASCII tables, structured JSON, or SARIF 2.1.0 for GitHub Code Scanning.

## Architecture

```text
  .sloplint.toml / CLI flags       Target paths or git diff (--staged / --diff-base)
              |                                           |
              v                                           v
     +-----------------+                         +-------------------+
     |  Config Loader  |                         | File & Diff Scope |
     | (tomllib / 3.10 |                         |  (git_diff.py)    |
     |  TOML fallback) |                         +-------------------+
     +-----------------+                                  |
              |                                           v
              +--------------------+----------------------+
                                   |
                                   v
                      +-------------------------+
                      |   AST + Token Engine    |
                      |      (analyzer.py)      |
                      |                         |
                      |  SLOP001..SLOP007 rules |<--- ImportEnvironment
                      |  Inline suppressions    |     (stdlib + repo + deps)
                      +-------------------------+
                                   |
                                   v
                      +-------------------------+
                      |        Reporters        |
                      |  table | json | sarif   |
                      +-------------------------+
```

## Installation

```bash
pip install git+https://github.com/amanhammadK/AI-Slop-Linter-for-code.git
```

Verify installation:

```bash
slop-lint --version
slop-lint rules
```

## Rules

| Rule | Name | Default | What it detects |
| --- | --- | --- | --- |
| `SLOP001` | `placeholder-stub` | `error` | Non-abstract functions whose body is only `pass`, `...`, or `raise NotImplementedError`, plus `TODO`/`FIXME`/`PLACEHOLDER` comments |
| `SLOP002` | `silent-broad-except` | `error` | Bare `except:` or `except Exception`/`BaseException` handlers whose body only executes `pass`, `...`, or bare/`None` `return` |
| `SLOP003` | `tautological-test` | `error` | Always-true assertions (`assert True`, `assert x == x`, `isinstance(x, object)`) and `test_*` functions with zero assertions |
| `SLOP004` | `unresolvable-import` | `error` | Hallucinated stdlib submodules, missing local/relative repo modules, and undeclared unresolvable packages |
| `SLOP005` | `dead-code-or-duplicate-key` | `warning` | Unreachable statements after `return`/`raise`/`break`/`continue` and duplicate literal keys in `dict` literals |
| `SLOP006` | `comment-bloat-or-boilerplate-doc` | `warning` | Excessive comment-to-code narration ratio and docstrings that merely restate the function name and parameter names |
| `SLOP007` | `placeholder-secret-or-url` | `error` | Hardcoded placeholder API keys (`sk-...`, `your-api-key`, `YOUR_TOKEN`) and placeholder URLs (`example.com`) in code literals |

Abstract methods (`@abstractmethod`), `@overload` declarations, `Protocol` classes, and optional imports inside `try ... except ImportError:` are respected automatically. Individual lines can also be suppressed with `# slop-lint: disable=SLOP001` or `# noqa: SLOP001`.

## Usage Examples

### Scan a directory

```bash
slop-lint scan src/
```

Sample output:

```text
LOCATION               RULE     SEVERITY  MESSAGE
---------------------------------------------------------------------------------------------
src/payments.py:12:1   SLOP001  ERROR     Function 'refund_charge' is an unimplemented stub (raise NotImplementedError(...))
src/payments.py:24:5   SLOP002  ERROR     Broad exception handler (except Exception) silently swallows errors via 'pass'
src/payments.py:31:15  SLOP007  ERROR     Detected hardcoded or placeholder API key in string literal ('sk-proj-placeholder12...')
src/utils.py:19:5      SLOP005  WARNING   Unreachable code after 'return' statement

Found 4 issue(s) (3 error(s), 1 warning(s)) in 2 file(s).
```

### Emit SARIF 2.1.0 for GitHub Code Scanning

```bash
slop-lint scan src/ --format sarif > results.sarif
```

### Scan only git-changed lines in CI or pre-commit

```bash
# Pre-commit: inspect only staged Python additions/modifications
slop-lint scan --staged

# Pull request CI: inspect only lines changed relative to main
slop-lint scan --diff-base origin/main --fail-on warning
```

### List rules as JSON

```bash
slop-lint rules --format json
```

## CLI Reference

| Command / Flag | Description |
| --- | --- |
| `slop-lint scan [PATHS...]` | Scan one or more Python files or directories (defaults to current directory) |
| `slop-lint rules` | Print all built-in rules (`SLOP001`-`SLOP007`) |
| `--format table\|json\|sarif` | Output format for `scan` (`table` or `json` for `rules`) |
| `--severity error\|warning` | Minimum severity to report (default: `warning`) |
| `--ignore-rule RULE` | Ignore a rule code; repeatable or comma-separated (e.g. `--ignore-rule SLOP006`) |
| `--fail-on error\|warning\|none` | Exit code `1` when findings meet threshold (default: `error`) |
| `--config PATH` | Path to `.sloplint.toml` (auto-discovered upward if omitted) |
| `--exclude GLOB` | Additional path/filename glob to exclude (repeatable) |
| `--staged` | Scan only staged Python lines from `git diff --cached` |
| `--diff-base REF` | Scan only Python lines changed relative to git revision `REF` |
| `--version` | Print installed `slop-lint` version |

Exit codes: `0` (clean / below `--fail-on` threshold), `1` (findings met `--fail-on`), `2` (CLI, config, or git invocation error).

## Configuration (`.sloplint.toml`)

Place a `.sloplint.toml` file at your repository root:

```toml
[slop_lint]
format = "table"
severity = "warning"
fail_on = "error"
ignore_rules = ["SLOP006"]
exclude = ["migrations/*", "generated/*"]
known_third_party = ["internal_sdk"]
max_comment_ratio = 0.6
min_code_lines = 10

[rules]
SLOP005 = "error"
SLOP006 = "warning"
```

## Development

```bash
pip install -e ".[dev]"
ruff format src tests
ruff check src tests
pytest -q
```

## License

MIT License. Copyright (c) 2026 Aman Hammad.
