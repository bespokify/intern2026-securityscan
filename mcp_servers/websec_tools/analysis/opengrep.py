"""Server-controlled, bounded Opengrep integration."""

from __future__ import annotations

import asyncio
import json
import os
import re
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from ..errors import ToolError, envelope
from .source import (
    IGNORED_DIRS,
    _resolve_relative,
    _validate_root,
    is_analyzer_safe,
    is_exposure_safe,
    relative_path,
)

DEFAULT_OPENGREP_PATH = "opengrep"
DEFAULT_RULESET = "p/default"
GLOBAL_TIMEOUT = 120.0
MAX_JSON_BYTES = 10 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_FINDINGS = 500
MAX_ERRORS = 100
MAX_OPTIONAL_DEPTH = 12
MAX_OPTIONAL_ENTRIES = 50
MAX_OPTIONAL_STRING = 2_048
_CHILD_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
) + (("SYSTEMROOT", "COMSPEC") if os.name == "nt" else ())
SENSITIVE_SCAN_EXCLUDES = (
    ".env*",
    "*.der",
    "*.jks",
    "*.kdb",
    "*.key",
    "*.p12",
    "*.pem",
    "*.pfx",
    "credentials",
    "credentials.json",
    "secrets.json",
)
_REGISTRY_RULESET = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OpengrepFinding(_Model):
    rule_id: str
    file: str
    start_line: int
    start_column: int | None = None
    end_line: int | None = None
    end_column: int | None = None
    message: str | None = None
    severity: str | None = None
    snippet: str | None = None
    metadata: dict[str, Any] | None = None
    metavariables: dict[str, Any] | None = None
    dataflow_trace: Any | None = None


class OpengrepAnalysisResult(_Model):
    tool: str = "opengrep"
    version: str | None = None
    ruleset: str
    status: str
    path: str
    files_scanned: int | None = None
    scanned_files: list[str] = Field(default_factory=list)
    findings: list[OpengrepFinding]
    errors: list[Any]


def _configuration(value: str | None, *, executable: bool = False) -> str:
    if value is None or value == "":
        return DEFAULT_OPENGREP_PATH if executable else DEFAULT_RULESET
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\x00" in value
        or any(ord(c) < 32 for c in value)
    ):
        raise ToolError("E_TOOL_UNAVAILABLE", "Opengrep configuration is invalid")
    if value.startswith("-"):
        raise ToolError("E_TOOL_UNAVAILABLE", "Opengrep configuration is invalid")
    if executable:
        return os.path.expanduser(value) if value.startswith("~") else value
    if _REGISTRY_RULESET.fullmatch(value):
        return value
    local = Path(value)
    if not local.is_absolute() or not local.exists():
        raise ToolError("E_TOOL_UNAVAILABLE", "Opengrep configuration is invalid")
    return str(local.resolve())


def _ruleset() -> tuple[str, str]:
    raw = os.environ.get("WEBSEC_OPENGREP_RULESET")
    configured = _configuration(raw)
    return configured, "local-approved" if Path(configured).is_absolute() else configured


def _cap(value: Any, depth: int = 0) -> Any:
    if depth >= MAX_OPTIONAL_DEPTH:
        return None
    if isinstance(value, str):
        return value[:MAX_OPTIONAL_STRING]
    if isinstance(value, list):
        return [_cap(item, depth + 1) for item in value[:MAX_OPTIONAL_ENTRIES]]
    if isinstance(value, dict):
        return {
            str(k)[:MAX_OPTIONAL_STRING]: _cap(v, depth + 1)
            for k, v in list(value.items())[:MAX_OPTIONAL_ENTRIES]
        }
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return None


def _clean_snippet(raw_snippet: Any) -> str | None:
    if not isinstance(raw_snippet, str):
        return None
    stripped = raw_snippet.strip()
    if not stripped or stripped.casefold() == "requires login":
        return None
    return raw_snippet[:MAX_OPTIONAL_STRING]


def _safe_diagnostic(value: Any, execution_root: Path, approved_root: Path, scan_path: Path) -> Any:
    capped = _cap(value)
    if isinstance(capped, dict) and isinstance(capped.get("path"), str):
        try:
            resolved = _resolve_reported_path(execution_root, capped["path"])
            if not _is_within(resolved, scan_path):
                raise ToolError("E_PARSE", "diagnostic path lies outside scan scope")
            capped["path"] = relative_path(approved_root, resolved)
        except ToolError:
            capped.pop("path", None)
        return capped
    return capped


def _normalize_trace(
    value: Any, execution_root: Path, approved_root: Path, scan_path: Path, depth: int = 0
) -> Any:
    if depth >= MAX_OPTIONAL_DEPTH:
        return None
    if isinstance(value, str):
        return value[:MAX_OPTIONAL_STRING]
    if isinstance(value, list):
        return [
            _normalize_trace(item, execution_root, approved_root, scan_path, depth + 1)
            for item in value[:MAX_OPTIONAL_ENTRIES]
        ]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in list(value.items())[:MAX_OPTIONAL_ENTRIES]:
            if str(k) == "path" and isinstance(v, str):
                try:
                    resolved = _resolve_reported_path(execution_root, v)
                    if _is_within(resolved, scan_path) and is_analyzer_safe(resolved):
                        out["path"] = relative_path(approved_root, resolved)
                except ToolError:
                    pass
            else:
                out[str(k)[:MAX_OPTIONAL_STRING]] = _normalize_trace(
                    v, execution_root, approved_root, scan_path, depth + 1
                )
        return out
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return None


def _location(value: Any) -> tuple[int, int | None]:
    if not isinstance(value, dict):
        return 0, None
    line = value.get("line")
    column = value.get("col")
    return (
        line if isinstance(line, int) and line > 0 else 0,
        column if isinstance(column, int) and column > 0 else None,
    )


def _find_execution_root(root: Path) -> Path:
    """Use the nearest Git worktree root so Opengrep targets nested roots reliably."""
    for candidate in (root, *root.parents):
        if (candidate / ".git").exists():
            return candidate
    return root


def _is_within(path: Path, boundary: Path) -> bool:
    try:
        path.relative_to(boundary)
    except ValueError:
        return False
    return True


def _is_symlink_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        return bool(callable(is_junction) and is_junction())
    except OSError:
        return True


def _resolve_reported_path(root: Path, value: str) -> Path:
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or any(ord(c) < 32 for c in value)
    ):
        raise ToolError("E_PARSE", "Opengrep output is invalid")
    try:
        reported = Path(value)
        is_abs = reported.is_absolute()
    except (OSError, ValueError):
        raise ToolError("E_PARSE", "Opengrep output is invalid") from None
    if is_abs:
        try:
            if _is_symlink_or_junction(reported):
                raise ToolError("E_PARSE", "Opengrep output is invalid")
            try:
                rel_candidate = reported.relative_to(root)
            except ValueError:
                rel_candidate = None
            if rel_candidate is not None:
                for parent in reported.parents:
                    if parent == root:
                        break
                    if _is_symlink_or_junction(parent):
                        raise ToolError("E_PARSE", "Opengrep output is invalid")
            resolved = reported.resolve(strict=True)
            resolved.relative_to(root)
        except ToolError:
            raise
        except (OSError, RuntimeError, ValueError):
            raise ToolError("E_PARSE", "Opengrep output is invalid") from None
        if not is_analyzer_safe(resolved):
            raise ToolError("E_PARSE", "Opengrep output is invalid")
        return resolved
    return _resolve_relative(root, value, reject_symlink=True)


def _normalize(
    raw: dict[str, Any],
    *,
    execution_root: Path,
    approved_root: Path,
    scan_path: Path,
    ruleset: str,
) -> tuple[dict[str, Any], bool]:
    results = raw.get("results")
    if not isinstance(results, list):
        raise ToolError("E_PARSE", "Opengrep output is invalid")
    errors = raw.get("errors", [])
    if not isinstance(errors, list):
        errors = []
    paths = raw.get("paths")
    scanned_files: list[str] = []
    if (
        isinstance(paths, dict)
        and isinstance(paths.get("scanned"), list)
        and all(isinstance(item, str) for item in paths["scanned"])
    ):
        for item in paths["scanned"]:
            resolved = _resolve_reported_path(execution_root, item)
            if not _is_within(resolved, scan_path) or not is_analyzer_safe(resolved):
                raise ToolError("E_PARSE", "Opengrep output contains an out-of-scope scanned path")
            scanned_files.append(relative_path(approved_root, resolved))
        scanned_files = sorted(set(scanned_files))
        files_scanned: int | None = len(scanned_files)
    else:
        files_scanned = None
    findings: list[OpengrepFinding] = []
    truncated = len(results) > MAX_FINDINGS
    for item in results[:MAX_FINDINGS]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("check_id"), str)
            or not isinstance(item.get("path"), str)
        ):
            continue
        try:
            finding_path = _resolve_reported_path(execution_root, item["path"])
        except ToolError:
            continue
        if not _is_within(finding_path, scan_path) or not is_analyzer_safe(finding_path):
            raise ToolError("E_PARSE", "Opengrep output contains an out-of-scope finding path")
        start_line, start_col = _location(item.get("start"))
        end_line, end_col = _location(item.get("end"))
        if start_line == 0:
            continue
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        exposed = is_exposure_safe(finding_path)
        metavars = extra.get("metavars") if isinstance(extra.get("metavars"), dict) else None
        if not exposed and metavars is not None:
            metavars = {
                key: value
                for key, value in metavars.items()
                if not (isinstance(value, dict) and "abstract_content" in value)
            }
        trace = extra.get("dataflow_trace") if exposed else None
        snippet = _clean_snippet(extra.get("lines")) if exposed else None
        findings.append(
            OpengrepFinding(
                rule_id=item["check_id"],
                file=relative_path(approved_root, finding_path),
                start_line=start_line,
                start_column=start_col,
                end_line=end_line or None,
                end_column=end_col,
                message=extra.get("message") if isinstance(extra.get("message"), str) else None,
                severity=extra.get("severity") if isinstance(extra.get("severity"), str) else None,
                snippet=snippet,
                metadata=(
                    _cap(extra.get("metadata")) if isinstance(extra.get("metadata"), dict) else None
                ),
                metavariables=_cap(metavars) if metavars is not None else None,
                dataflow_trace=(
                    _normalize_trace(trace, execution_root, approved_root, scan_path)
                    if trace is not None
                    else None
                ),
            )
        )
    version = raw.get("version") if isinstance(raw.get("version"), str) else None
    result = OpengrepAnalysisResult(
        ruleset=ruleset,
        status="completed",
        path=relative_path(approved_root, scan_path),
        version=version,
        files_scanned=files_scanned,
        scanned_files=scanned_files,
        findings=findings,
        errors=[
            _safe_diagnostic(error, execution_root, approved_root, scan_path)
            for error in errors[:MAX_ERRORS]
        ],
    ).model_dump(mode="json")
    return result, truncated


Runner = Callable[[list[str], Path, Path, Path], Awaitable[int]]


async def _default_runner(argv: list[str], cwd: Path, output_path: Path, stderr_path: Path) -> int:
    child_env = {key: os.environ[key] for key in _CHILD_ENV_ALLOWLIST if key in os.environ}
    stderr_handle = stderr_path.open("wb")
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            cwd=str(cwd),
            env=child_env,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=stderr_handle,
        )
        wait_task = asyncio.create_task(process.wait())
        try:
            while True:
                done, _ = await asyncio.wait({wait_task}, timeout=0.1)
                if output_path.exists() and output_path.stat().st_size > MAX_JSON_BYTES:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
                    raise ToolError("E_TOOL_FAILED", "Opengrep output is too large")
                if stderr_path.exists() and stderr_path.stat().st_size > MAX_STDERR_BYTES:
                    if process.returncode is None:
                        process.kill()
                        await process.wait()
                    raise ToolError("E_TOOL_FAILED", "Opengrep diagnostics are too large")
                if done:
                    return int(wait_task.result() or 0)
        except asyncio.CancelledError:
            if process.returncode is None:
                process.kill()
                await process.wait()
            raise
        finally:
            if not wait_task.done():
                wait_task.cancel()
    except FileNotFoundError:
        raise ToolError("E_TOOL_UNAVAILABLE", "Opengrep is unavailable") from None
    except OSError:
        raise ToolError("E_TOOL_UNAVAILABLE", "Opengrep is unavailable") from None
    finally:
        stderr_handle.close()


async def analyze_source(
    target: str, path: str = ".", *, runner: Runner | None = None
) -> dict[str, Any]:
    root = _validate_root(target)
    scan_path = _resolve_relative(root, path, reject_symlink=True)
    if not scan_path.is_dir() and not scan_path.is_file():
        raise ToolError("E_INVALID_ARGUMENT", "scan path is invalid")
    executable = _configuration(os.environ.get("WEBSEC_OPENGREP_PATH"), executable=True)
    configured_ruleset, output_ruleset = _ruleset()
    execution_root = _find_execution_root(root)
    relative_scan = relative_path(execution_root, scan_path)
    with tempfile.TemporaryDirectory(prefix="websec-opengrep-") as temp_name:
        temp = Path(temp_name)
        output_path, stderr_path = temp / "result.json", temp / "stderr.log"
        argv = [
            # Primary --json output: Opengrep applies --dataflow-traces and --taint-intrafile
            # to the primary JSON output.
            executable,
            "scan",
            "--json",
            f"--output={output_path}",
            f"--config={configured_ruleset}",
            "--taint-intrafile",
            "--disable-version-check",
            "--no-git-ignore",
            "--no-rewrite-rule-ids",
            "--dataflow-traces",
            "--max-target-bytes=1000000",
            "--max-lines-per-finding=10",
            "--max-chars-per-line=200",
            "--timeout=5",
            "--timeout-threshold=3",
            "--jobs=1",
        ]
        argv.extend(f"--exclude={name}" for name in sorted(IGNORED_DIRS))
        argv.extend(f"--exclude={name}" for name in SENSITIVE_SCAN_EXCLUDES)
        argv.extend(["--", relative_scan])
        execute = runner or _default_runner
        try:
            code = await asyncio.wait_for(
                execute(argv, execution_root, output_path, stderr_path), timeout=GLOBAL_TIMEOUT
            )
        except TimeoutError:
            raise ToolError("E_TIMEOUT", "Opengrep timed out") from None
        if code != 0:
            raise ToolError("E_TOOL_FAILED", "Opengrep failed")
        try:
            if not output_path.exists() or output_path.stat().st_size > MAX_JSON_BYTES:
                raise ToolError("E_PARSE", "Opengrep output is invalid")
            raw = json.loads(output_path.read_text(encoding="utf-8"))
        except ToolError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise ToolError("E_PARSE", "Opengrep output is invalid") from None
    if not isinstance(raw, dict):
        raise ToolError("E_PARSE", "Opengrep output is invalid")
    data, truncated = _normalize(
        raw,
        execution_root=execution_root,
        approved_root=root,
        scan_path=scan_path,
        ruleset=output_ruleset,
    )
    return envelope(
        f"Opengrep completed with {len(data['findings'])} findings", data, truncated=truncated
    )


__all__ = ["OpengrepAnalysisResult", "OpengrepFinding", "analyze_source"]
