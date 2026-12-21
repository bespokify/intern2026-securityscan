"""Self-diagnostic environment checker for ``python -m websecuritycheck doctor``."""

from __future__ import annotations

import importlib.metadata
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

CheckKind = Literal["python", "package", "binary", "browser"]
CheckStatus = Literal["OK", "MISSING", "VERSION_MISMATCH", "ERROR"]

VersionRunner = Callable[[list[str], float], tuple[int, str, str]]
WhichFn = Callable[[str], str | None]
PackageChecker = Callable[[str], str | None]
ChromiumLocator = Callable[[], str | None]

_SEMVER_RE = re.compile(r"\bv?(\d+\.\d+(?:\.\d+)?)\b")
_MIN_PYTHON = (3, 11)
_DEFAULT_TIMEOUT_SECONDS = 8.0

_SAFE_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "PLAYWRIGHT_BROWSERS_PATH",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "COMSPEC",
)

_PACKAGE_SPECS: tuple[tuple[str, tuple[int, int] | None, bool, str], ...] = (
    ("pydantic", (2, 11), True, "pip install 'pydantic>=2.11'"),
    ("httpx", (0, 28), True, "pip install 'httpx>=0.28'"),
    ("pyyaml", (6, 0), True, "pip install 'pyyaml>=6'"),
    ("mcp", (2, 1), True, "pip install 'mcp>=2.1'"),
    ("cryptography", (46, 0), True, "pip install 'cryptography>=46'"),
    ("tree-sitter", (0, 23), True, "pip install 'tree-sitter>=0.23'"),
    ("tree-sitter-javascript", (0, 23), True, "pip install 'tree-sitter-javascript>=0.23'"),
    ("tree-sitter-typescript", (0, 23), True, "pip install 'tree-sitter-typescript>=0.23'"),
    ("playwright", None, True, "pip install playwright && playwright install chromium"),
    (
        "strands-agents",
        (1, 58),
        False,
        "pip install 'strands-agents>=1.58' (required for LLM agent mode)",
    ),
    ("openai", (1, 0), False, "pip install 'openai>=1.0' (required for OpenAI LLM planner)"),
)


@dataclass(frozen=True)
class _BinarySpec:
    name: str
    env_var: str
    version_args: tuple[tuple[str, ...], ...]
    min_major: int | None
    required: bool
    install_hint: str


_BINARY_SPECS: tuple[_BinarySpec, ...] = (
    _BinarySpec(
        name="opengrep",
        env_var="WEBSEC_OPENGREP_PATH",
        version_args=(("--version",),),
        min_major=1,
        required=True,
        install_hint="Install opengrep >=2.1.0 (https://github.com/opengrep/opengrep/releases)",
    ),
    _BinarySpec(
        name="sqlmap",
        env_var="WEBSEC_SQLMAP_PATH",
        version_args=(("--version",),),
        min_major=1,
        required=True,
        install_hint="Install sqlmap >=1.10 (https://github.com/sqlmapproject/sqlmap)",
    ),
    _BinarySpec(
        name="dalfox",
        env_var="WEBSEC_DALFOX_PATH",
        version_args=(("--version",), ("version",)),
        min_major=2,
        required=True,
        install_hint="Install dalfox v2.13+ or v3.x (https://github.com/hahwul/dalfox/releases)",
    ),
    _BinarySpec(
        name="nuclei",
        env_var="WEBSEC_NUCLEI_PATH",
        version_args=(("-version", "-duc"), ("-version",)),
        min_major=3,
        required=True,
        install_hint="Install nuclei v3.x (https://github.com/projectdiscovery/nuclei/releases)",
    ),
)


@dataclass(frozen=True)
class ToolCheckResult:
    """Single environment diagnostic check result."""

    name: str
    kind: CheckKind
    required: bool
    status: CheckStatus
    version: str | None = None
    path: str | None = None
    install_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "required": self.required,
            "status": self.status,
            "version": self.version,
            "path": self.path,
            "install_hint": self.install_hint,
        }


@dataclass(frozen=True)
class DoctorReport:
    """Aggregated environment diagnostic report."""

    checks: tuple[ToolCheckResult, ...]

    @property
    def all_required_ok(self) -> bool:
        return all(c.status == "OK" for c in self.checks if c.required)

    @property
    def all_ok(self) -> bool:
        return all(c.status == "OK" for c in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "all_required_ok": self.all_required_ok,
            "all_ok": self.all_ok,
            "checks": [c.to_dict() for c in self.checks],
        }

    def format_table(self) -> str:
        header = f"{'COMPONENT':<22} {'KIND':<9} {'REQ':<5} {'STATUS':<17} {'VERSION':<12} DETAIL"
        sep = "-" * len(header)
        lines = [header, sep]
        for c in self.checks:
            req = "yes" if c.required else "opt"
            ver = c.version or "-"
            detail = c.path or c.install_hint or "-"
            if c.status != "OK" and c.install_hint:
                detail = c.install_hint
            lines.append(
                f"{c.name:<22} {c.kind:<9} {req:<5} {c.status:<17} {ver:<12} {detail}"
            )
        summary = "READY" if self.all_required_ok else "ACTION REQUIRED"
        lines.append(sep)
        lines.append(f"Summary: {summary} (required checks OK: {self.all_required_ok})")
        return "\n".join(lines)


def _sanitized_env(env: Mapping[str, str]) -> dict[str, str]:
    return {k: v for k, v in env.items() if k in _SAFE_ENV_KEYS and v}


def _default_version_runner(
    argv: list[str],
    timeout_seconds: float,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str, str]:
    proc = subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_seconds,
        check=False,
        env=_sanitized_env(env if env is not None else os.environ),
    )
    return proc.returncode, proc.stdout, proc.stderr


def _default_package_checker(dist_name: str) -> str | None:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _default_chromium_locator(env: Mapping[str, str]) -> str | None:
    roots: list[Path] = []
    custom = (env.get("PLAYWRIGHT_BROWSERS_PATH") or "").strip()
    if custom and custom != "0":
        roots.append(Path(custom))
    if os.name == "nt":
        local_app = (env.get("LOCALAPPDATA") or "").strip()
        if local_app:
            roots.append(Path(local_app) / "ms-playwright")
    else:
        home = (env.get("HOME") or "").strip()
        if home:
            roots.append(Path(home) / ".cache" / "ms-playwright")
        roots.append(Path("/ms-playwright"))

    exe_names = (
        ("chrome.exe", "headless_shell.exe")
        if os.name == "nt"
        else ("chrome", "headless_shell", "chrome-headless-shell")
    )
    for root in roots:
        if not root.is_dir():
            continue
        try:
            for child in sorted(root.iterdir()):
                if not child.is_dir() or not child.name.startswith("chromium"):
                    continue
                for exe_name in exe_names:
                    for match in child.rglob(exe_name):
                        if match.is_file():
                            return str(match)
        except OSError:
            continue
    return None


def _parse_version(text: str) -> str | None:
    match = _SEMVER_RE.search(text or "")
    return match.group(1) if match else None


def _major_minor_of(version: str | None) -> tuple[int, int] | None:
    if not version:
        return None
    parts = version.split(".")
    if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
        return None
    return int(parts[0]), int(parts[1])


def _major_of(version: str | None) -> int | None:
    if not version:
        return None
    head = version.split(".", 1)[0]
    return int(head) if head.isdigit() else None


def _resolve_binary(spec: _BinarySpec, env: Mapping[str, str], which_fn: WhichFn) -> str | None:
    override = (env.get(spec.env_var) or "").strip()
    if override:
        cand = Path(override)
        if cand.is_file():
            return str(cand)
        return which_fn(override)
    return which_fn(spec.name)


def _check_binary(
    spec: _BinarySpec,
    *,
    env: Mapping[str, str],
    which_fn: WhichFn,
    version_runner: VersionRunner,
    timeout_seconds: float,
) -> ToolCheckResult:
    resolved = _resolve_binary(spec, env, which_fn)
    if not resolved:
        return ToolCheckResult(
            name=spec.name,
            kind="binary",
            required=spec.required,
            status="MISSING",
            version=None,
            path=None,
            install_hint=spec.install_hint,
        )

    last_error: str | None = None
    for args in spec.version_args:
        try:
            rc, stdout, stderr = version_runner([resolved, *args], timeout_seconds)
        except (TimeoutError, subprocess.TimeoutExpired):
            last_error = f"Timed out checking {spec.name} version"
            continue
        except OSError as exc:
            last_error = f"Failed executing {spec.name}: {exc}"
            continue

        combined = f"{stdout}\n{stderr}"
        ver = _parse_version(combined)
        if rc == 0:
            if spec.min_major is not None:
                major = _major_of(ver)
                if major is None or major < spec.min_major:
                    return ToolCheckResult(
                        name=spec.name,
                        kind="binary",
                        required=spec.required,
                        status="VERSION_MISMATCH",
                        version=ver,
                        path=resolved,
                        install_hint=f"Requires >={spec.min_major}.x. {spec.install_hint}",
                    )
            return ToolCheckResult(
                name=spec.name,
                kind="binary",
                required=spec.required,
                status="OK",
                version=ver,
                path=resolved,
                install_hint=None,
            )
        last_error = f"Exit code {rc} running {spec.name} {' '.join(args)}"

    return ToolCheckResult(
        name=spec.name,
        kind="binary",
        required=spec.required,
        status="ERROR",
        version=None,
        path=resolved,
        install_hint=last_error or spec.install_hint,
    )


def run_doctor(
    *,
    env: Mapping[str, str] | None = None,
    which_fn: WhichFn = shutil.which,
    version_runner: VersionRunner | None = None,
    package_checker: PackageChecker = _default_package_checker,
    chromium_locator: ChromiumLocator | None = None,
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
) -> DoctorReport:
    """Run non-destructive environment diagnostics for WebSecuritySDK."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    runner: VersionRunner = (
        version_runner
        if version_runner is not None
        else lambda argv, t: _default_version_runner(argv, t, env=eff_env)
    )
    locate_chromium: ChromiumLocator = (
        chromium_locator
        if chromium_locator is not None
        else lambda: _default_chromium_locator(eff_env)
    )

    checks: list[ToolCheckResult] = []

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = (sys.version_info.major, sys.version_info.minor) >= _MIN_PYTHON
    checks.append(
        ToolCheckResult(
            name="python",
            kind="python",
            required=True,
            status="OK" if py_ok else "VERSION_MISMATCH",
            version=py_ver,
            path=sys.executable,
            install_hint=None if py_ok else "Install Python >=3.11",
        )
    )

    for dist_name, min_ver, required, hint in _PACKAGE_SPECS:
        ver = package_checker(dist_name)
        if ver is None:
            pkg_status: CheckStatus = "MISSING"
            pkg_hint: str | None = hint
        elif min_ver is not None:
            parsed = _major_minor_of(_parse_version(ver))
            if parsed is None or parsed < min_ver:
                pkg_status = "VERSION_MISMATCH"
                pkg_hint = f"Requires >={min_ver[0]}.{min_ver[1]}. {hint}"
            else:
                pkg_status = "OK"
                pkg_hint = None
        else:
            pkg_status = "OK"
            pkg_hint = None
        checks.append(
            ToolCheckResult(
                name=dist_name,
                kind="package",
                required=required,
                status=pkg_status,
                version=ver,
                path=None,
                install_hint=pkg_hint,
            )
        )

    for spec in _BINARY_SPECS:
        checks.append(
            _check_binary(
                spec,
                env=eff_env,
                which_fn=which_fn,
                version_runner=runner,
                timeout_seconds=timeout_seconds,
            )
        )

    chromium_path = locate_chromium()
    chromium_exists = bool(chromium_path and Path(chromium_path).is_file())
    checks.append(
        ToolCheckResult(
            name="playwright-chromium",
            kind="browser",
            required=True,
            status="OK" if chromium_exists else "MISSING",
            version=None,
            path=chromium_path if chromium_exists else None,
            install_hint=(
                None if chromium_exists else "Run: playwright install --with-deps chromium"
            ),
        )
    )

    return DoctorReport(checks=tuple(checks))
