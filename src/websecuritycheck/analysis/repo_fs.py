"""Shared repository filesystem confinement and safe structured-data loaders."""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "coverage",
        "htmlcov",
        ".tox",
    }
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_DEFAULT_MAX_BYTES = 512_000


def is_symlink_or_junction(path: Path) -> bool:
    """Return True if path is a symlink, Windows NTFS junction, or cannot be inspected."""
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if callable(is_junction) and is_junction():
            return True
    except OSError:
        return True
    return False


def has_symlink_or_junction_component(path: Path, stop_at: Path | None = None) -> bool:
    """Return True if path or any parent component (stopping at stop_at) is a symlink/junction."""
    try:
        current = path
        while True:
            if is_symlink_or_junction(current):
                return True
            if stop_at is not None and current == stop_at:
                break
            if current.parent == current:
                break
            current = current.parent
    except OSError:
        return True
    return False


def iter_repo_files(
    root: Path,
    *,
    suffixes: frozenset[str] | None = None,
    skip_dirs: frozenset[str] = IGNORED_DIRS,
    max_files: int | None = None,
) -> Iterator[Path]:
    """Deterministically walk non-symlinked, non-junction files inside root, pruning skip_dirs."""
    raw_root = Path(root)
    if is_symlink_or_junction(raw_root):
        return
    try:
        resolved_root = raw_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return
    if not resolved_root.is_dir():
        return

    norm_suffixes = frozenset(s.lower() for s in suffixes) if suffixes is not None else None
    yielded = 0

    for dirpath, dirnames, filenames in os.walk(resolved_root, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in skip_dirs:
                continue
            dir_path = current_dir / dname
            if is_symlink_or_junction(dir_path):
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_dir / fname
            if is_symlink_or_junction(fpath):
                continue
            if norm_suffixes is not None and fpath.suffix.lower() not in norm_suffixes:
                continue
            try:
                if not fpath.is_file():
                    continue
                fpath.relative_to(resolved_root)
            except (OSError, ValueError):
                continue
            yield fpath
            yielded += 1
            if max_files is not None and yielded >= max_files:
                return


def is_secret_artifact_path(path: Path) -> bool:
    """Return True for credential/key artifact files (never regular source files)."""
    from mcp_servers.websec_tools.analysis.source import SENSITIVE_NAMES, SENSITIVE_SUFFIXES

    name = path.name.lower()
    return (
        name.startswith(".env")
        or name in SENSITIVE_NAMES
        or name.endswith((*SENSITIVE_SUFFIXES, ".kdbx"))
    )


def resolve_repo_file(
    root: Path,
    rel_path: str | Path,
    *,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    check_exposure: bool = True,
) -> Path | None:
    """Safely resolve a confined regular file inside root without following symlinks/junctions."""
    rel_str = str(rel_path)
    if not rel_str or "\x00" in rel_str or any(ord(c) < 32 for c in rel_str):
        return None
    norm_fwd = rel_str.replace("\\", "/")
    if norm_fwd.startswith("/") or _WINDOWS_DRIVE_RE.match(norm_fwd):
        return None
    pure = PurePosixPath(norm_fwd)
    if not pure.parts or pure.parts == (".",) or ".." in pure.parts:
        return None

    raw_root = Path(root)
    if is_symlink_or_junction(raw_root):
        return None
    try:
        resolved_root = raw_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not resolved_root.is_dir():
        return None

    candidate = resolved_root.joinpath(*pure.parts)
    if has_symlink_or_junction_component(candidate, stop_at=resolved_root):
        return None

    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(resolved_root)
        if not resolved.is_file() or is_symlink_or_junction(resolved):
            return None
        if check_exposure:
            from mcp_servers.websec_tools.analysis.source import is_exposure_safe

            if not is_exposure_safe(resolved):
                return None
        if resolved.stat().st_size > max_bytes:
            return None
        return resolved
    except (OSError, RuntimeError, ValueError):
        return None


def _read_regular_file_bytes(path: Path, max_bytes: int) -> bytes | None:
    """Read up to max_bytes from a regular file descriptor, using O_NOFOLLOW when available."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            os.close(fd)
            return None
        fh = os.fdopen(fd, "rb")
    except OSError:
        with contextlib.suppress(OSError):
            os.close(fd)
        return None
    try:
        with fh:
            data = fh.read(max_bytes + 1)
    except OSError:
        return None
    if len(data) > max_bytes:
        return None
    return data


def read_repo_bytes_safe(
    root: Path,
    rel_path: str | Path,
    *,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    check_exposure: bool = True,
) -> bytes | None:
    """Read raw bytes from a confined regular file inside root with an fd-enforced size cap."""
    resolved = resolve_repo_file(
        root, rel_path, max_bytes=max_bytes, check_exposure=check_exposure
    )
    if resolved is None:
        return None
    return _read_regular_file_bytes(resolved, max_bytes)


def read_repo_text_safe(
    root: Path,
    rel_path: str | Path,
    *,
    max_bytes: int = _DEFAULT_MAX_BYTES,
    check_exposure: bool = True,
) -> str | None:
    """Read UTF-8 text from a confined regular file inside root with an fd-enforced size cap."""
    raw = read_repo_bytes_safe(
        root, rel_path, max_bytes=max_bytes, check_exposure=check_exposure
    )
    if raw is None:
        return None
    return raw.decode("utf-8", errors="replace")


def safe_yaml_load(text: str, *, max_aliases: int = 0, max_depth: int = 32) -> Any:
    """Parse YAML via a SafeLoader that rejects anchors/aliases and caps nesting depth."""

    class _BoundedSafeLoader(yaml.SafeLoader):
        def __init__(self, stream: str) -> None:
            super().__init__(stream)
            self._alias_count = 0
            self._depth = 0

        def compose_node(self, parent: Any, index: Any) -> Any:
            if self.check_event(yaml.AliasEvent):
                self._alias_count += 1
                if self._alias_count > max_aliases:
                    raise yaml.YAMLError("YAML aliases are not permitted")
                return super().compose_node(parent, index)

            event = self.peek_event()
            if (
                max_aliases == 0
                and isinstance(
                    event,
                    (yaml.ScalarEvent, yaml.SequenceStartEvent, yaml.MappingStartEvent),
                )
                and event.anchor is not None
            ):
                raise yaml.YAMLError("YAML anchors are not permitted")

            if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
                self._depth += 1
                if self._depth > max_depth:
                    raise yaml.YAMLError(f"YAML nesting depth exceeds {max_depth}")
                try:
                    return super().compose_node(parent, index)
                finally:
                    self._depth -= 1

            return super().compose_node(parent, index)

    try:
        return yaml.load(text, Loader=_BoundedSafeLoader)
    except RecursionError as exc:
        raise yaml.YAMLError("YAML nesting depth exceeded recursion limit") from exc


def safe_json_loads(text: str) -> Any:
    """Parse JSON safely, returning None on invalid JSON or excessive nesting."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, RecursionError, TypeError, ValueError):
        return None


__all__ = [
    "IGNORED_DIRS",
    "_read_regular_file_bytes",
    "has_symlink_or_junction_component",
    "is_secret_artifact_path",
    "is_symlink_or_junction",
    "iter_repo_files",
    "read_repo_bytes_safe",
    "read_repo_text_safe",
    "resolve_repo_file",
    "safe_json_loads",
    "safe_yaml_load",
]
