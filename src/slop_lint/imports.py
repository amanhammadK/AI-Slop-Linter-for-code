"""Import resolution helpers for SLOP004 (hallucinated/unresolvable imports)."""

from __future__ import annotations

import ast
import importlib.util
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from slop_lint.config import load_toml_text

# Platform-specific standard library modules that may not exist on the host OS.
_PLATFORM_STDLIB_MODULES: frozenset[str] = frozenset(
    {
        "curses",
        "fcntl",
        "grp",
        "msvcrt",
        "nis",
        "ossaudiodev",
        "posix",
        "pwd",
        "readline",
        "resource",
        "spwd",
        "syslog",
        "termios",
        "tty",
        "winreg",
        "winsound",
        "_winapi",
    }
)

# Common PyPI distribution name -> top-level import name mappings.
_PACKAGE_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "attrs": ("attr", "attrs"),
    "beautifulsoup4": ("bs4",),
    "dnspython": ("dns",),
    "gitpython": ("git",),
    "google_protobuf": ("google",),
    "opencv_python": ("cv2",),
    "opencv_python_headless": ("cv2",),
    "pillow": ("PIL",),
    "protobuf": ("google",),
    "psycopg2_binary": ("psycopg2",),
    "pydantic_settings": ("pydantic_settings",),
    "pyjwt": ("jwt",),
    "pymongo": ("pymongo", "bson"),
    "python_dateutil": ("dateutil",),
    "python_dotenv": ("dotenv",),
    "python_jose": ("jose",),
    "python_multipart": ("multipart",),
    "pyyaml": ("yaml",),
    "scikit_learn": ("sklearn",),
    "typing_extensions": ("typing_extensions",),
}

_DEP_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _normalize_dist_name(raw_name: str) -> str:
    return re.sub(r"[-_.]+", "_", raw_name.strip()).lower()


def _parse_requirement_names(lines: list[str]) -> set[str]:
    names: set[str] = set()
    for line in lines:
        stripped = line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "git+", "http://", "https://")):
            continue
        match = _DEP_NAME_RE.match(stripped)
        if not match:
            continue
        norm = _normalize_dist_name(match.group(1))
        names.add(norm)
        for alias in _PACKAGE_IMPORT_ALIASES.get(norm, ()):
            names.add(alias)
    return names


def _collect_declared_dependencies(repo_root: Path) -> set[str]:
    declared: set[str] = set()
    pyproject = repo_root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = load_toml_text(pyproject.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        project = data.get("project")
        if isinstance(project, dict):
            deps = project.get("dependencies")
            if isinstance(deps, list):
                declared.update(_parse_requirement_names([str(d) for d in deps]))
            opt_deps = project.get("optional-dependencies")
            if isinstance(opt_deps, dict):
                for group_deps in opt_deps.values():
                    if isinstance(group_deps, list):
                        declared.update(_parse_requirement_names([str(d) for d in group_deps]))

    for req_file in repo_root.glob("requirements*.txt"):
        if req_file.is_file():
            try:
                declared.update(
                    _parse_requirement_names(req_file.read_text(encoding="utf-8").splitlines())
                )
            except OSError:
                continue

    return declared


def _has_python_files(directory: Path) -> bool:
    try:
        for child in directory.iterdir():
            if child.is_file() and child.suffix == ".py":
                return True
    except OSError:
        return False
    return False


@dataclass
class ImportEnvironment:
    """Resolved module universe for validating Python imports in a repository."""

    repo_root: Path
    source_roots: tuple[Path, ...]
    local_top_modules: set[str] = field(default_factory=set)
    declared_dependencies: set[str] = field(default_factory=set)
    known_third_party: set[str] = field(default_factory=set)
    stdlib_modules: frozenset[str] = field(
        default_factory=lambda: (
            frozenset(sys.stdlib_module_names) | frozenset(sys.builtin_module_names)
        )
    )
    _env_spec_cache: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def for_root(
        cls,
        repo_root: Path,
        known_third_party: set[str] | None = None,
    ) -> ImportEnvironment:
        """Build an ImportEnvironment rooted at repo_root."""
        resolved_root = repo_root.resolve()
        candidate_roots: list[Path] = [resolved_root]
        src_dir = resolved_root / "src"
        if src_dir.is_dir():
            candidate_roots.append(src_dir)

        local_top: set[str] = set()
        for root in candidate_roots:
            try:
                entries = list(root.iterdir())
            except OSError:
                continue
            for entry in entries:
                if entry.name.startswith(".") or entry.name in {
                    "__pycache__",
                    "venv",
                    ".venv",
                    "build",
                    "dist",
                    "node_modules",
                }:
                    continue
                if entry.is_file() and entry.suffix == ".py" and entry.stem != "__init__":
                    local_top.add(entry.stem)
                elif (
                    entry.is_dir()
                    and entry.name.isidentifier()
                    and ((entry / "__init__.py").is_file() or _has_python_files(entry))
                ):
                    local_top.add(entry.name)

        declared = _collect_declared_dependencies(resolved_root)
        return cls(
            repo_root=resolved_root,
            source_roots=tuple(candidate_roots),
            local_top_modules=local_top,
            declared_dependencies=declared,
            known_third_party=set(known_third_party or ()),
        )

    def _find_spec_exists(self, module_name: str) -> bool:
        if module_name in self._env_spec_cache:
            return self._env_spec_cache[module_name]
        try:
            exists = importlib.util.find_spec(module_name) is not None
        except (ImportError, ValueError, AttributeError):
            exists = False
        self._env_spec_cache[module_name] = exists
        return exists

    def _local_module_exists(self, parts: list[str]) -> bool:
        """Check whether a dotted local module path resolves to a file or package."""
        for root in self.source_roots:
            candidate_dir = root.joinpath(*parts)
            candidate_file = candidate_dir.with_suffix(".py")
            if candidate_file.is_file() or candidate_dir.is_dir():
                return True
        return False

    def _local_symbol_or_submodule_exists(self, module_parts: list[str], symbol: str) -> bool:
        """Check if a local package contains a submodule or top-level symbol definition."""
        if self._local_module_exists([*module_parts, symbol]):
            return True
        for root in self.source_roots:
            init_file = root.joinpath(*module_parts, "__init__.py")
            mod_file = root.joinpath(*module_parts).with_suffix(".py")
            target = init_file if init_file.is_file() else mod_file
            if not target.is_file():
                continue
            try:
                tree = ast.parse(target.read_text(encoding="utf-8"))
            except (OSError, SyntaxError):
                return True
            if _ast_defines_or_reexports(tree, symbol):
                return True
        return False

    def check_import(self, module_name: str, file_path: Path | None = None) -> str | None:
        """Return an error reason if an absolute `import X` cannot be resolved, else None."""
        parts = module_name.split(".")
        top = parts[0]

        if top == "__future__":
            return None

        # 1. Standard library module check
        if top in self.stdlib_modules:
            if len(parts) == 1 or top in _PLATFORM_STDLIB_MODULES:
                return None
            if top == "os" and parts == ["os", "path"]:
                return None
            if self._find_spec_exists(module_name):
                return None
            return f"Standard library submodule '{module_name}' does not exist"

        # 2. Local repository module check
        if top in self.local_top_modules:
            if self._local_module_exists(parts):
                return None
            return f"Local module '{module_name}' does not exist in repository"

        # Sibling module next to the file being scanned
        if file_path is not None:
            sibling_dir = file_path.resolve().parent
            if (sibling_dir / f"{top}.py").is_file() or (
                sibling_dir / top / "__init__.py"
            ).is_file():
                target = sibling_dir.joinpath(*parts)
                if target.with_suffix(".py").is_file() or target.is_dir():
                    return None
                return f"Local module '{module_name}' does not exist relative to {sibling_dir.name}"

        # 3. Explicitly allowed third-party or declared dependency
        if top in self.known_third_party or top.lower() in self.declared_dependencies:
            return None

        # 4. Installed in current Python environment
        if self._find_spec_exists(top):
            return None

        return (
            f"Unresolvable import '{module_name}': not in stdlib, repository packages, "
            "declared dependencies, or installed environment"
        )

    def check_relative_import(
        self,
        level: int,
        module: str | None,
        names: list[str],
        file_path: Path | None,
    ) -> list[str]:
        """Return error reasons for any unresolvable relative import targets."""
        if file_path is None:
            return []
        base_dir = file_path.resolve().parent
        for _ in range(level - 1):
            base_dir = base_dir.parent

        reasons: list[str] = []
        if module:
            parts = module.split(".")
            target_dir = base_dir.joinpath(*parts)
            target_file = target_dir.with_suffix(".py")
            if not target_file.is_file() and not target_dir.is_dir():
                dots = "." * level
                reasons.append(f"Unresolvable relative import '{dots}{module}'")
            return reasons

        for name in names:
            if name == "*":
                continue
            target_dir = base_dir / name
            target_file = base_dir / f"{name}.py"
            init_file = base_dir / "__init__.py"
            if target_file.is_file() or target_dir.is_dir():
                continue
            if init_file.is_file():
                try:
                    tree = ast.parse(init_file.read_text(encoding="utf-8"))
                except (OSError, SyntaxError):
                    continue
                if _ast_defines_or_reexports(tree, name):
                    continue
            dots = "." * level
            reasons.append(f"Unresolvable relative import '{dots}{name}'")
        return reasons

    def check_import_from(
        self,
        module: str | None,
        level: int,
        names: list[str],
        file_path: Path | None = None,
    ) -> list[str]:
        """Return error reasons for an ast.ImportFrom statement."""
        if level > 0:
            return self.check_relative_import(level, module, names, file_path)
        if not module:
            return []
        module_err = self.check_import(module, file_path=file_path)
        if module_err is not None:
            return [module_err]

        # When targeting a local package directory with __init__.py, verify
        # imported names resolve to a submodule or exported symbol.
        parts = module.split(".")
        if parts[0] in self.local_top_modules:
            for root in self.source_roots:
                pkg_dir = root.joinpath(*parts)
                init_file = pkg_dir / "__init__.py"
                if pkg_dir.is_dir() and init_file.is_file():
                    missing: list[str] = []
                    for name in names:
                        if name == "*":
                            continue
                        if not self._local_symbol_or_submodule_exists(parts, name):
                            missing.append(f"Cannot resolve '{name}' from local package '{module}'")
                    return missing
        return []


def _ast_defines_or_reexports(tree: ast.Module, symbol: str) -> bool:
    """Return True if a module defines, imports, or dynamically exports symbol."""
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == symbol:
                return True
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == symbol:
                    return True
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.target.id == symbol:
                return True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                bound = alias.asname or alias.name.split(".")[0]
                if bound == symbol:
                    return True
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    return True
                bound = alias.asname or alias.name
                if bound == symbol:
                    return True
        elif isinstance(node, ast.If):
            # Conservative: if module has conditional exports, assume it may define symbol.
            for sub in ast.walk(node):
                if isinstance(sub, ast.Name) and sub.id == symbol:
                    return True
    return False
