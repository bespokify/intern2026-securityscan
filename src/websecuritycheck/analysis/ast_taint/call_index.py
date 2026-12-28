"""Bounded hop budgets, cycle guards, and per-run repo AST caching for multi-hop taint."""

from __future__ import annotations

import ast
import posixpath
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from ..repo_fs import iter_repo_files
from .js_ts_ast_utils import _js_parse
from .models import _JS_SUFFIXES, _TS_SUFFIXES, _resolve_repo_file

DEFAULT_MAX_HOP_DEPTH = 4


@dataclass(frozen=True, slots=True)
class TaintHopBudget:
    """Hard deterministic bounds for inter-procedural multi-hop AST taint traversal."""

    max_hop_depth: int = DEFAULT_MAX_HOP_DEPTH
    max_call_sites_per_hop: int = 12
    max_total_hops_visited: int = 48
    max_files_scanned: int = 400


@dataclass(slots=True)
class TaintHopState:
    """Mutable per-sink traversal counter tracking depth reached and budget exhaustion."""

    hops_used: int = 0
    max_depth_reached: int = 0
    budget_exhausted: bool = False

    def try_consume_hop(self, depth: int, budget: TaintHopBudget) -> bool:
        """Attempt to consume one hop at ``depth``; sets ``budget_exhausted`` if denied."""
        if depth > budget.max_hop_depth or self.hops_used >= budget.max_total_hops_visited:
            self.budget_exhausted = True
            return False
        self.hops_used += 1
        if depth > self.max_depth_reached:
            self.max_depth_reached = depth
        return True


def _normalize_rel_posix(file_path: str) -> str | None:
    raw = file_path.replace("\\", "/").strip()
    if not raw or raw.startswith("/"):
        return None
    while raw.startswith("./"):
        raw = raw[2:]
    if not raw or raw.startswith("/"):
        return None
    norm = posixpath.normpath(raw)
    if norm in {"", "."} or norm.startswith("..") or norm.startswith("/"):
        return None
    return norm


class RepoAstCache:
    """Fail-closed per-run repository file index and parsed AST cache (Python + JS/TS)."""

    def __init__(self, repo_root: str | Path, *, max_files_scanned: int = 400) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._max_files_scanned = max(1, max_files_scanned)
        self._file_lists: dict[str, tuple[str, ...]] = {}
        self._py_cache: dict[str, tuple[str, ast.Module] | None] = {}
        self._js_cache: dict[str, tuple[bytes, str, Any] | None] = {}
        self._parse_count: int = 0

    @property
    def repo_root(self) -> Path:
        return self._repo_root

    def stats_parse_count(self) -> int:
        """Return total number of disk-read + AST-parse operations performed by this cache."""
        return self._parse_count

    def list_source_files(self, kind: Literal["python", "js_ts"]) -> tuple[str, ...]:
        """List deterministic relative POSIX source paths under ``repo_root`` (cached)."""
        if kind in self._file_lists:
            return self._file_lists[kind]

        allowed_suffixes = (
            frozenset({".py"}) if kind == "python" else (_JS_SUFFIXES | _TS_SUFFIXES)
        )
        found: list[str] = []

        for cand in iter_repo_files(
            self._repo_root,
            suffixes=allowed_suffixes,
            max_files=self._max_files_scanned,
        ):
            try:
                rel_posix = cand.relative_to(self._repo_root).as_posix()
            except ValueError:
                continue
            if _resolve_repo_file(self._repo_root, rel_posix) is None:
                continue
            found.append(rel_posix)

        result = tuple(found)
        self._file_lists[kind] = result
        return result

    def get_python_module(self, file_path: str) -> tuple[str, ast.Module] | None:
        """Read and parse a Python file inside ``repo_root`` once, caching both hits and misses."""
        rel = _normalize_rel_posix(file_path)
        if rel is None:
            return None
        if rel in self._py_cache:
            return self._py_cache[rel]

        safe_path = _resolve_repo_file(self._repo_root, rel)
        if safe_path is None or safe_path.suffix.lower() != ".py":
            self._py_cache[rel] = None
            return None

        try:
            src = safe_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            self._py_cache[rel] = None
            return None

        self._parse_count += 1
        try:
            mod = ast.parse(src, filename=rel)
        except SyntaxError:
            self._py_cache[rel] = None
            return None

        entry = (src, mod)
        self._py_cache[rel] = entry
        return entry

    def get_js_ts_tree(self, file_path: str) -> tuple[bytes, str, Any] | None:
        """Read and Tree-sitter parse a JS/TS file once, caching both hits and misses."""
        rel = _normalize_rel_posix(file_path)
        if rel is None:
            return None
        if rel in self._js_cache:
            return self._js_cache[rel]

        safe_path = _resolve_repo_file(self._repo_root, rel)
        if safe_path is None:
            self._js_cache[rel] = None
            return None
        suffix = safe_path.suffix.lower()
        if suffix not in _JS_SUFFIXES and suffix not in _TS_SUFFIXES:
            self._js_cache[rel] = None
            return None

        try:
            raw_bytes = safe_path.read_bytes()
        except OSError:
            self._js_cache[rel] = None
            return None

        self._parse_count += 1
        tree = _js_parse(raw_bytes, is_ts=suffix in _TS_SUFFIXES)
        if tree is None:
            self._js_cache[rel] = None
            return None

        entry = (raw_bytes, raw_bytes.decode("utf-8", errors="replace"), tree)
        self._js_cache[rel] = entry
        return entry


__all__ = [
    "DEFAULT_MAX_HOP_DEPTH",
    "RepoAstCache",
    "TaintHopBudget",
    "TaintHopState",
]
