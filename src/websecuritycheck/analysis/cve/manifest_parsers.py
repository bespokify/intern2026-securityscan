"""Bounded parsers for npm and Python dependency manifests and lockfiles."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import Field

from websecuritycheck.domain.analysis_models import StrictModel

from ..repo_fs import safe_json_loads

_MAX_LOCKFILE_DEPTH = 32
_MAX_LOCKFILE_ENTRIES = 50_000
_EXACT_NPM_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_EXACT_PYPI_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_PY_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]*\])?\s*(.*)$")
_PY_EXACT_PIN_RE = re.compile(r"^={2,3}\s*([^\s,;#]+)$")
_YARN_HEADER_RE = re.compile(r'^"?((?:@[^/@\s]+/)?[^@\s,"]+)@[^"]+?"?:\s*$')
_YARN_VERSION_RE = re.compile(r'^\s+version(?:\s+|:\s*)"?([^"\s]+)"?\s*$')


class ManifestDependency(StrictModel):
    """Normalized dependency entry extracted from a repository manifest."""

    ecosystem: Literal["npm", "PyPI"]
    package_name: str = Field(min_length=1)
    version: str | None = None
    is_exact_version: bool
    manifest_file: str = Field(min_length=1)


def _parse_package_lock(text: str) -> tuple[list[ManifestDependency], list[str]]:
    deps: list[ManifestDependency] = []
    warnings: list[str] = []
    data = safe_json_loads(text)
    if data is None:
        warnings.append("Corrupt or unsafe JSON in package-lock.json")
        return deps, warnings

    if not isinstance(data, dict):
        warnings.append("Invalid package-lock.json: top-level JSON value must be an object")
        return deps, warnings

    packages = data.get("packages")
    if isinstance(packages, Mapping):
        count = 0
        for pkg_path, meta in packages.items():
            if count >= _MAX_LOCKFILE_ENTRIES:
                warnings.append("package-lock.json packages truncated at safety limit")
                break
            if not isinstance(pkg_path, str) or not pkg_path or not isinstance(meta, Mapping):
                continue
            if "node_modules/" not in pkg_path:
                continue
            pkg_name = pkg_path.rsplit("node_modules/", 1)[-1].strip()
            raw_ver = meta.get("version")
            if not pkg_name or not isinstance(raw_ver, str):
                continue
            ver = raw_ver.strip()
            is_exact = bool(_EXACT_NPM_VERSION_RE.fullmatch(ver))
            deps.append(
                ManifestDependency(
                    ecosystem="npm",
                    package_name=pkg_name,
                    version=ver if ver else None,
                    is_exact_version=is_exact,
                    manifest_file="package-lock.json",
                )
            )
            count += 1

    # Also support lockfile v1 nested "dependencies" when "packages" is absent or empty
    if not deps and isinstance(data.get("dependencies"), Mapping):
        stack: list[tuple[Mapping[str, Any], int]] = [(data["dependencies"], 0)]
        count = 0
        while stack:
            current_map, depth = stack.pop()
            if depth > _MAX_LOCKFILE_DEPTH:
                warnings.append("package-lock.json dependency nesting exceeded depth limit")
                continue
            for pkg_name, meta in current_map.items():
                if count >= _MAX_LOCKFILE_ENTRIES:
                    warnings.append("package-lock.json dependencies truncated at safety limit")
                    stack.clear()
                    break
                if not isinstance(pkg_name, str) or not pkg_name.strip():
                    continue
                if not isinstance(meta, Mapping):
                    continue
                raw_ver = meta.get("version")
                if isinstance(raw_ver, str) and raw_ver.strip():
                    ver = raw_ver.strip()
                    is_exact = bool(_EXACT_NPM_VERSION_RE.fullmatch(ver))
                    deps.append(
                        ManifestDependency(
                            ecosystem="npm",
                            package_name=pkg_name.strip(),
                            version=ver,
                            is_exact_version=is_exact,
                            manifest_file="package-lock.json",
                        )
                    )
                    count += 1
                nested = meta.get("dependencies")
                if isinstance(nested, Mapping):
                    stack.append((nested, depth + 1))

    return deps, warnings


def _parse_package_json(text: str) -> tuple[list[ManifestDependency], list[str]]:
    deps: list[ManifestDependency] = []
    warnings: list[str] = []
    data = safe_json_loads(text)
    if data is None:
        warnings.append("Corrupt or unsafe JSON in package.json")
        return deps, warnings

    if not isinstance(data, dict):
        warnings.append("Invalid package.json: top-level JSON value must be an object")
        return deps, warnings

    for section in ("dependencies", "optionalDependencies"):
        sec_map = data.get(section)
        if not isinstance(sec_map, Mapping):
            continue
        for pkg_name, raw_spec in sec_map.items():
            if not isinstance(pkg_name, str) or not pkg_name.strip():
                continue
            spec = raw_spec.strip() if isinstance(raw_spec, str) else ""
            is_exact = bool(_EXACT_NPM_VERSION_RE.fullmatch(spec))
            deps.append(
                ManifestDependency(
                    ecosystem="npm",
                    package_name=pkg_name.strip(),
                    version=spec if spec else None,
                    is_exact_version=is_exact,
                    manifest_file="package.json",
                )
            )
    return deps, warnings


def _parse_python_requirement_spec(
    raw_spec: str,
    *,
    manifest_file: str,
) -> ManifestDependency | None:
    line = raw_spec.split("#", 1)[0].strip()
    if not line:
        return None
    if line.startswith(("-", "http://", "https://", "git+", "file:")):
        return None
    # Strip PEP 508 environment markers (e.g. "; python_version >= '3.8'")
    req_part = line.split(";", 1)[0].strip()
    if not req_part or "@" in req_part:
        return None

    m = _PY_REQ_RE.fullmatch(req_part)
    if not m:
        return None
    pkg_name = m.group(1).strip()
    version_spec = m.group(2).strip()
    if not version_spec:
        return ManifestDependency(
            ecosystem="PyPI",
            package_name=pkg_name,
            version=None,
            is_exact_version=False,
            manifest_file=manifest_file,
        )

    m_exact = _PY_EXACT_PIN_RE.fullmatch(version_spec)
    if m_exact:
        ver = m_exact.group(1).strip()
        if _EXACT_PYPI_VERSION_RE.fullmatch(ver):
            return ManifestDependency(
                ecosystem="PyPI",
                package_name=pkg_name,
                version=ver,
                is_exact_version=True,
                manifest_file=manifest_file,
            )

    return ManifestDependency(
        ecosystem="PyPI",
        package_name=pkg_name,
        version=version_spec,
        is_exact_version=False,
        manifest_file=manifest_file,
    )


def _parse_requirements_txt(text: str) -> tuple[list[ManifestDependency], list[str]]:
    deps: list[ManifestDependency] = []
    for raw_line in text.splitlines():
        dep = _parse_python_requirement_spec(raw_line, manifest_file="requirements.txt")
        if dep is not None:
            deps.append(dep)
    return deps, []


def _parse_pyproject_toml(text: str) -> tuple[list[ManifestDependency], list[str]]:
    deps: list[ManifestDependency] = []
    warnings: list[str] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        warnings.append(f"Corrupt TOML in pyproject.toml: {exc}")
        return deps, warnings

    project = data.get("project")
    if isinstance(project, Mapping):
        raw_deps = project.get("dependencies")
        if isinstance(raw_deps, list):
            for entry in raw_deps:
                if not isinstance(entry, str):
                    continue
                dep = _parse_python_requirement_spec(entry, manifest_file="pyproject.toml")
                if dep is not None:
                    deps.append(dep)

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, Mapping) else None
    poetry_deps = poetry.get("dependencies") if isinstance(poetry, Mapping) else None
    if isinstance(poetry_deps, Mapping):
        for pkg_name, raw_spec in poetry_deps.items():
            if not isinstance(pkg_name, str) or pkg_name.casefold().strip() == "python":
                continue
            spec_str = ""
            if isinstance(raw_spec, str):
                spec_str = raw_spec.strip()
            elif isinstance(raw_spec, Mapping) and isinstance(raw_spec.get("version"), str):
                spec_str = str(raw_spec["version"]).strip()
            is_exact = bool(_EXACT_PYPI_VERSION_RE.fullmatch(spec_str))
            deps.append(
                ManifestDependency(
                    ecosystem="PyPI",
                    package_name=pkg_name.strip(),
                    version=spec_str or None,
                    is_exact_version=is_exact,
                    manifest_file="pyproject.toml",
                )
            )
    return deps, warnings


def _parse_poetry_lock(text: str) -> tuple[list[ManifestDependency], list[str]]:
    deps: list[ManifestDependency] = []
    warnings: list[str] = []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        warnings.append(f"Corrupt TOML in poetry.lock: {exc}")
        return deps, warnings
    packages = data.get("package")
    if isinstance(packages, list):
        for idx, pkg in enumerate(packages):
            if idx >= _MAX_LOCKFILE_ENTRIES:
                warnings.append("poetry.lock packages truncated at safety limit")
                break
            if not isinstance(pkg, Mapping):
                continue
            name = pkg.get("name")
            ver = pkg.get("version")
            if not isinstance(name, str) or not name.strip() or not isinstance(ver, str):
                continue
            ver_s = ver.strip()
            deps.append(
                ManifestDependency(
                    ecosystem="PyPI",
                    package_name=name.strip(),
                    version=ver_s or None,
                    is_exact_version=bool(_EXACT_PYPI_VERSION_RE.fullmatch(ver_s)),
                    manifest_file="poetry.lock",
                )
            )
    return deps, warnings


def _parse_pipfile_lock(text: str) -> tuple[list[ManifestDependency], list[str]]:
    deps: list[ManifestDependency] = []
    warnings: list[str] = []
    data = safe_json_loads(text)
    if data is None:
        warnings.append("Corrupt or unsafe JSON in Pipfile.lock")
        return deps, warnings
    if not isinstance(data, Mapping):
        return deps, warnings
    default_map = data.get("default")
    if isinstance(default_map, Mapping):
        for pkg_name, meta in default_map.items():
            if not isinstance(pkg_name, str) or not isinstance(meta, Mapping):
                continue
            raw_ver = meta.get("version")
            if not isinstance(raw_ver, str) or not raw_ver.strip():
                continue
            m_exact = _PY_EXACT_PIN_RE.fullmatch(raw_ver.strip())
            ver_s = m_exact.group(1).strip() if m_exact else raw_ver.strip()
            deps.append(
                ManifestDependency(
                    ecosystem="PyPI",
                    package_name=pkg_name.strip(),
                    version=ver_s,
                    is_exact_version=bool(_EXACT_PYPI_VERSION_RE.fullmatch(ver_s)),
                    manifest_file="Pipfile.lock",
                )
            )
    return deps, warnings


def _parse_yarn_lock(text: str) -> tuple[list[ManifestDependency], list[str]]:
    deps: list[ManifestDependency] = []
    warnings: list[str] = []
    current_pkg: str | None = None
    count = 0
    for line in text.splitlines():
        if count >= _MAX_LOCKFILE_ENTRIES:
            warnings.append("yarn.lock entries truncated at safety limit")
            break
        if line and not line[0].isspace() and not line.startswith("#"):
            first_selector = line.split(",", 1)[0].strip()
            if not first_selector.endswith(":"):
                first_selector += ":"
            hm = _YARN_HEADER_RE.match(first_selector)
            current_pkg = hm.group(1).strip() if hm else None
            continue
        if current_pkg is not None:
            vm = _YARN_VERSION_RE.match(line)
            if vm:
                ver_s = vm.group(1).strip()
                deps.append(
                    ManifestDependency(
                        ecosystem="npm",
                        package_name=current_pkg,
                        version=ver_s,
                        is_exact_version=bool(_EXACT_NPM_VERSION_RE.fullmatch(ver_s)),
                        manifest_file="yarn.lock",
                    )
                )
                count += 1
                current_pkg = None
    return deps, warnings


__all__ = [
    "ManifestDependency",
    "_parse_package_json",
    "_parse_package_lock",
    "_parse_pipfile_lock",
    "_parse_poetry_lock",
    "_parse_pyproject_toml",
    "_parse_python_requirement_spec",
    "_parse_requirements_txt",
    "_parse_yarn_lock",
]
