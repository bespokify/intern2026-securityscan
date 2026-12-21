"""Source snapshot discovery, hashing, and git revision metadata."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ..repo_fs import (
    IGNORED_DIRS as _IGNORED_DIRS,
)
from ..repo_fs import (
    has_symlink_or_junction_component,
    is_symlink_or_junction,
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_HASH_CHUNK_BYTES = 65_536
_MAX_SNAPSHOT_FILE_BYTES = 16 * 1024 * 1024
_MAX_SNAPSHOT_TOTAL_BYTES = 256 * 1024 * 1024
_GIT_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
)


def _has_symlink_component(path: Path, stop_at: Path | None = None) -> bool:
    """Check whether a path or any of its parent components is a symlink or junction."""
    return has_symlink_or_junction_component(path, stop_at=stop_at)


def _safe_git_env() -> dict[str, str]:
    """Build a minimal git environment with system config disabled and host secrets stripped."""
    env: dict[str, str] = {
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    for key in _GIT_ENV_ALLOWLIST:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    return env


def _find_git_root(path: Path, *, stop_at: Path | None = None) -> Path | None:
    """Walk parent directories to locate the enclosing .git root without climbing past stop_at."""
    for candidate in (path, *path.parents):
        if (candidate / ".git").exists():
            return candidate
        if stop_at is not None and candidate == stop_at:
            break
    return None


def _stream_file_into_hasher(
    hasher: hashlib._Hash,
    file_path: Path,
    *,
    max_file_bytes: int,
    remaining_bytes: int,
) -> tuple[int | None, str | None]:
    """Stream a regular file into hasher using 64KB chunks with O_NOFOLLOW and size caps."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(file_path, flags)
    except OSError as exc:
        return None, f"Failed to open source file: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None, "Non-regular source file is not permitted"
        if st.st_size > max_file_bytes:
            os.close(fd)
            return None, "Source file exceeds snapshot per-file size limit"
        if st.st_size > remaining_bytes:
            os.close(fd)
            return None, "Snapshot exceeds total byte limit"
        fh = os.fdopen(fd, "rb")
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.close(fd)
        return None, f"Failed to stat source file: {exc}"

    expected_size = st.st_size
    hasher.update(expected_size.to_bytes(8, "big"))
    bytes_read = 0
    try:
        with fh:
            while True:
                chunk = fh.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > expected_size or bytes_read > max_file_bytes:
                    return None, "Source file changed size during snapshot hashing"
                hasher.update(chunk)
    except OSError as exc:
        return None, f"Failed to read source file: {exc}"
    if bytes_read != expected_size:
        return None, "Source file changed size during snapshot hashing"
    return bytes_read, None


@dataclass(frozen=True)
class SourceSnapshotInfo:
    """Deterministic snapshot metadata for static source verification."""

    source_revision: str | None
    git_head: str | None
    tree_sha256: str | None
    is_dirty: bool
    error: str | None = None


def resolve_source_snapshot(target_root: str | Path, subpath: str = ".") -> SourceSnapshotInfo:
    """Deterministically resolve source snapshot revision, tree hash, and dirty status."""
    raw_root = Path(target_root)
    if is_symlink_or_junction(raw_root):
        return SourceSnapshotInfo(
            source_revision=None,
            git_head=None,
            tree_sha256=None,
            is_dirty=False,
            error="Symlinked repository root is not permitted",
        )
    try:
        resolved_root = raw_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return SourceSnapshotInfo(
            source_revision=None,
            git_head=None,
            tree_sha256=None,
            is_dirty=False,
            error="Target repository root does not exist or cannot be resolved",
        )
    if not resolved_root.is_dir():
        return SourceSnapshotInfo(
            source_revision=None,
            git_head=None,
            tree_sha256=None,
            is_dirty=False,
            error="Target repository root is not a directory",
        )

    if subpath and subpath != ".":
        if "\x00" in subpath or any(ord(c) < 32 for c in subpath):
            return SourceSnapshotInfo(
                source_revision=None,
                git_head=None,
                tree_sha256=None,
                is_dirty=False,
                error="Invalid subpath",
            )
        norm_sub = subpath.replace("\\", "/")
        if norm_sub.startswith("/") or _WINDOWS_DRIVE_RE.match(norm_sub):
            return SourceSnapshotInfo(
                source_revision=None,
                git_head=None,
                tree_sha256=None,
                is_dirty=False,
                error="Absolute subpath is not permitted",
            )
        pure_sub = PurePosixPath(norm_sub)
        if ".." in pure_sub.parts:
            return SourceSnapshotInfo(
                source_revision=None,
                git_head=None,
                tree_sha256=None,
                is_dirty=False,
                error="Subpath traversal is not permitted",
            )
        candidate_target = (
            resolved_root.joinpath(*pure_sub.parts) if pure_sub.parts else resolved_root
        )
        if has_symlink_or_junction_component(candidate_target, stop_at=resolved_root):
            return SourceSnapshotInfo(
                source_revision=None,
                git_head=None,
                tree_sha256=None,
                is_dirty=False,
                error="Symlinked subpath is not permitted",
            )
        try:
            target_path = candidate_target.resolve(strict=True)
            target_path.relative_to(resolved_root)
        except (OSError, RuntimeError, ValueError):
            return SourceSnapshotInfo(
                source_revision=None,
                git_head=None,
                tree_sha256=None,
                is_dirty=False,
                error="Subpath escapes repository root or does not exist",
            )
    else:
        target_path = resolved_root

    files_to_hash: list[tuple[str, Path]] = []
    if target_path.is_file():
        if is_symlink_or_junction(target_path):
            return SourceSnapshotInfo(
                source_revision=None,
                git_head=None,
                tree_sha256=None,
                is_dirty=False,
                error="Symlinked source file is not permitted",
            )
        files_to_hash.append((target_path.name, target_path))
    else:
        for dirpath, dirnames, filenames in os.walk(target_path, topdown=True, followlinks=False):
            current_dir = Path(dirpath)
            # Prune ignored directories BEFORE symlink/junction checks (e.g. node_modules/.bin/*).
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                if dname in _IGNORED_DIRS:
                    continue
                dir_candidate = current_dir / dname
                if is_symlink_or_junction(dir_candidate):
                    return SourceSnapshotInfo(
                        source_revision=None,
                        git_head=None,
                        tree_sha256=None,
                        is_dirty=False,
                        error="Symlinked source directory is not permitted",
                    )
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                candidate = current_dir / fname
                try:
                    rel = candidate.relative_to(target_path)
                except ValueError:
                    continue
                if any(part in _IGNORED_DIRS for part in rel.parts):
                    continue
                if is_symlink_or_junction(candidate):
                    return SourceSnapshotInfo(
                        source_revision=None,
                        git_head=None,
                        tree_sha256=None,
                        is_dirty=False,
                        error=f"Symlinked source file is not permitted: {rel.as_posix()}",
                    )
                if candidate.is_file():
                    files_to_hash.append((rel.as_posix(), candidate))

    hasher = hashlib.sha256()
    total_hashed_bytes = 0
    for rel_posix, file_path in sorted(files_to_hash, key=lambda x: x[0]):
        rel_bytes = rel_posix.encode("utf-8")
        hasher.update(len(rel_bytes).to_bytes(8, "big"))
        hasher.update(rel_bytes)
        bytes_read, hash_err = _stream_file_into_hasher(
            hasher,
            file_path,
            max_file_bytes=_MAX_SNAPSHOT_FILE_BYTES,
            remaining_bytes=_MAX_SNAPSHOT_TOTAL_BYTES - total_hashed_bytes,
        )
        if hash_err is not None or bytes_read is None:
            return SourceSnapshotInfo(
                source_revision=None,
                git_head=None,
                tree_sha256=None,
                is_dirty=False,
                error=f"Failed to hash source file {rel_posix}: {hash_err}",
            )
        total_hashed_bytes += bytes_read
    tree_sha256 = hasher.hexdigest() if files_to_hash else None

    git_root = _find_git_root(resolved_root, stop_at=resolved_root)
    git_head: str | None = None
    is_dirty = False
    git_env = _safe_git_env()

    if git_root is not None:
        try:
            completed_head = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "rev-parse",
                    "HEAD",
                ],
                cwd=git_root,
                env=git_env,
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if completed_head.returncode == 0:
                head_str = completed_head.stdout.strip()
                if head_str and len(head_str) >= 7 and "\n" not in head_str:
                    git_head = head_str
        except (OSError, subprocess.TimeoutExpired):
            pass

        if git_head is not None:
            try:
                rel_to_git = target_path.relative_to(git_root).as_posix()
            except ValueError:
                rel_to_git = "."

            try:
                status_cmd = [
                    "git",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "status",
                    "--porcelain=v1",
                    "-z",
                    "--untracked-files=all",
                ]
                if rel_to_git != ".":
                    status_cmd.extend(["--", rel_to_git])

                completed_status = subprocess.run(
                    status_cmd,
                    cwd=git_root,
                    env=git_env,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if completed_status.returncode == 0:
                    status_out = completed_status.stdout.strip()
                    is_dirty = bool(status_out)
            except (OSError, subprocess.TimeoutExpired):
                pass

    resolved_revision = git_head or (f"tree:{tree_sha256}" if tree_sha256 else None)
    return SourceSnapshotInfo(
        source_revision=resolved_revision,
        git_head=git_head,
        tree_sha256=tree_sha256,
        is_dirty=is_dirty,
        error=None,
    )


def _source_revision(target_root: str) -> str | None:
    return resolve_source_snapshot(target_root).source_revision


__all__ = [
    "_IGNORED_DIRS",
    "SourceSnapshotInfo",
    "_find_git_root",
    "_has_symlink_component",
    "_source_revision",
    "resolve_source_snapshot",
]
