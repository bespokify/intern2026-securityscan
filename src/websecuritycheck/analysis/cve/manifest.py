"""Fail-closed dependency manifest extractor and technology seeder for Module 2."""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Mapping, Set
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from websecuritycheck.domain import (
    ArtifactType,
    EvidenceArtifactRecord,
    Id,
    TechnologyCategory,
    TechnologyRecord,
    TestingMode,
)
from websecuritycheck.domain.analysis_models import Module2AnalysisRequest, StrictModel
from websecuritycheck.identity import stable_hash
from websecuritycheck.recon.evidence import RecordIdAllocator

from ..opengrep_adapter import resolve_source_snapshot, validate_source_analysis_scope
from ..repo_fs import (
    has_symlink_or_junction_component,
    is_symlink_or_junction,
    read_repo_bytes_safe,
    safe_json_loads,
)
from .version_matcher import parse_bounded_semver_interval

_DEFAULT_MAX_MANIFEST_BYTES = 5_000_000
_MAX_LOCKFILE_DEPTH = 32
_MAX_LOCKFILE_ENTRIES = 50_000
_EXACT_NPM_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_EXACT_PYPI_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_PY_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[^\]]*\])?\s*(.*)$")
_PY_EXACT_PIN_RE = re.compile(r"^={2,3}\s*([^\s,;#]+)$")

_MANIFEST_PRODUCER_ID = "dependency_manifest_extractor"

_KNOWN_FRAMEWORK_PACKAGES: frozenset[str] = frozenset(
    {
        "django",
        "ejs",
        "express",
        "fastapi",
        "flask",
        "handlebars",
        "jinja",
        "jinja2",
        "jsonwebtoken",
        "lodash",
        "lxml",
        "mako",
        "marsdb",
        "mongoose",
        "pug",
        "pyyaml",
        "sequelize",
        "spring-data-mongodb",
        "spring-framework",
        "sqlalchemy",
        "tornado",
        "vm2",
    }
)


class ManifestDependency(StrictModel):
    """Normalized dependency entry extracted from a repository manifest."""

    ecosystem: Literal["npm", "PyPI"]
    package_name: str = Field(min_length=1)
    version: str | None = None
    is_exact_version: bool
    manifest_file: str = Field(min_length=1)


class ManifestExtractionResult(StrictModel):
    """Fail-closed extraction output for repository dependency manifests."""

    dependencies: tuple[ManifestDependency, ...] = ()
    limitations: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


class ManifestTechSeedingResult(StrictModel):
    """Deterministic result of seeding exact-version manifest dependencies into TargetModel."""

    seeded_request: Module2AnalysisRequest
    seeded_technologies: tuple[TechnologyRecord, ...] = ()
    analysis_evidence_records: tuple[EvidenceArtifactRecord, ...] = ()
    limitations: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


def _read_safe_manifest(
    root: Path,
    filename: str,
    *,
    max_bytes: int,
) -> tuple[str | None, str | None]:
    """Read a manifest file inside root with symlink, junction, containment, and size guards.

    Returns (text, warning). If the file does not exist, returns (None, None).
    """
    candidate = root / filename
    try:
        if is_symlink_or_junction(candidate):
            return None, f"Skipped symlinked manifest file: {filename}"
        if candidate.parent != root and has_symlink_or_junction_component(
            candidate.parent, stop_at=root
        ):
            return None, f"Skipped manifest file with symlinked parent: {filename}"
        if not candidate.exists():
            return None, None
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
        if not resolved.is_file():
            return None, f"Skipped non-regular manifest path: {filename}"
        size = resolved.stat().st_size
        if size > max_bytes:
            return (
                None,
                f"Skipped oversized manifest file {filename} ({size} bytes > {max_bytes} bytes)",
            )
        raw = read_repo_bytes_safe(root, filename, max_bytes=max_bytes, check_exposure=True)
        if raw is None:
            return None, f"Failed to read manifest file {filename}"
        return raw.decode("utf-8"), None
    except (OSError, RuntimeError, UnicodeDecodeError, ValueError) as exc:
        return None, f"Failed to read manifest file {filename}: {exc}"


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


_YARN_HEADER_RE = re.compile(r'^"?((?:@[^/@\s]+/)?[^@\s,"]+)@[^"]+?"?:\s*$')
_YARN_VERSION_RE = re.compile(r'^\s+version(?:\s+|:\s*)"?([^"\s]+)"?\s*$')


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


def extract_dependency_manifests(
    repo_root: str | Path,
    *,
    max_bytes: int = _DEFAULT_MAX_MANIFEST_BYTES,
) -> ManifestExtractionResult:
    """Parse npm and Python dependency manifests in repo_root fail-closed."""
    try:
        root_candidate = Path(repo_root)
        if is_symlink_or_junction(root_candidate):
            return ManifestExtractionResult(
                limitations=(f"Repository root must not be a symlink or junction: {repo_root}",)
            )
        if not root_candidate.exists() or not root_candidate.is_dir():
            return ManifestExtractionResult(
                limitations=(f"Repository root does not exist or is not a directory: {repo_root}",)
            )
        root = root_candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        return ManifestExtractionResult(
            limitations=(f"Unable to resolve repository root {repo_root}: {exc}",)
        )

    all_deps: list[ManifestDependency] = []
    warnings: list[str] = []
    limitations: list[str] = []

    parsers = (
        ("package-lock.json", _parse_package_lock),
        ("yarn.lock", _parse_yarn_lock),
        ("package.json", _parse_package_json),
        ("poetry.lock", _parse_poetry_lock),
        ("Pipfile.lock", _parse_pipfile_lock),
        ("requirements.txt", _parse_requirements_txt),
        ("pyproject.toml", _parse_pyproject_toml),
    )

    for filename, parser_fn in parsers:
        text, read_warn = _read_safe_manifest(root, filename, max_bytes=max_bytes)
        if read_warn is not None:
            warnings.append(read_warn)
        if text is None:
            continue
        parsed_deps, parse_warns = parser_fn(text)
        all_deps.extend(parsed_deps)
        warnings.extend(parse_warns)

    # Prefer exact versions (e.g. from package-lock.json) over unpinned ranges for the same package
    exact_pkg_keys: set[tuple[str, str]] = {
        (d.ecosystem, d.package_name.casefold()) for d in all_deps if d.is_exact_version
    }

    deduped: dict[tuple[str, str, str | None], ManifestDependency] = {}
    for dep in all_deps:
        pkg_key = (dep.ecosystem, dep.package_name.casefold())
        if not dep.is_exact_version and pkg_key in exact_pkg_keys:
            continue
        full_key = (dep.ecosystem, dep.package_name.casefold(), dep.version)
        if full_key not in deduped:
            deduped[full_key] = dep

    sorted_deps = tuple(
        sorted(
            deduped.values(),
            key=lambda d: (
                d.ecosystem,
                d.package_name.casefold(),
                d.version or "",
                d.manifest_file,
            ),
        )
    )

    return ManifestExtractionResult(
        dependencies=sorted_deps,
        limitations=tuple(sorted(set(limitations))),
        warnings=tuple(sorted(set(warnings))),
    )


def _infer_technology_category(package_name: str) -> TechnologyCategory:
    if package_name.casefold().strip() in _KNOWN_FRAMEWORK_PACKAGES:
        return TechnologyCategory.FRAMEWORK
    return TechnologyCategory.OTHER


def seed_manifest_technologies(
    request: Module2AnalysisRequest,
    *,
    evidence_allocator: RecordIdAllocator | None = None,
    captured_at: datetime | None = None,
    existing_evidence_ids: Set[str] | None = None,
    max_bytes: int = _DEFAULT_MAX_MANIFEST_BYTES,
    include_bounded_ranges: bool = False,
) -> ManifestTechSeedingResult:
    """Ground exact-version manifest dependencies as TechnologyRecords without mutating request."""
    authorized_path, refusal = validate_source_analysis_scope(
        request, require_existing_filesystem=True
    )
    if refusal is not None or not authorized_path:
        return ManifestTechSeedingResult(
            seeded_request=request,
            limitations=(refusal or "MISSING_AUTHORIZED_PATH",),
        )

    rules = request.target_model.scope_rules
    if rules is None or rules.testing_mode == TestingMode.BLACKBOX or not request.source_repo_path:
        return ManifestTechSeedingResult(
            seeded_request=request,
            limitations=("BLACKBOX_OR_MISSING_SOURCE_REPO",),
        )

    repo_root = Path(authorized_path)
    snapshot = resolve_source_snapshot(repo_root)
    if snapshot.error:
        return ManifestTechSeedingResult(
            seeded_request=request,
            limitations=(f"Snapshot error: {snapshot.error}",),
        )

    extracted = extract_dependency_manifests(repo_root, max_bytes=max_bytes)

    existing_tech_keys: set[tuple[str, str]] = {
        (t.name.casefold().strip(), (t.version or "").casefold().strip())
        for t in request.target_model.technologies
    }

    all_known_evidence: set[str] = {str(evd.evidence_id) for evd in request.evidence_records}
    for tech in request.target_model.technologies:
        all_known_evidence.update(str(r) for r in tech.evidence_refs)
    for ep in request.target_model.endpoints:
        all_known_evidence.update(str(r) for r in ep.evidence_refs)
    if existing_evidence_ids:
        all_known_evidence.update(str(x) for x in existing_evidence_ids)

    allocator = evidence_allocator or RecordIdAllocator(all_known_evidence)
    capture_time = captured_at or request.target_model.last_updated or datetime.now(UTC)

    seeded_techs: list[TechnologyRecord] = []
    evidence_records: list[EvidenceArtifactRecord] = []

    for dep in extracted.dependencies:
        if not dep.version:
            continue
        if not dep.is_exact_version and not (
            include_bounded_ranges and parse_bounded_semver_interval(dep.version) is not None
        ):
            continue
        dedup_key = (dep.package_name.casefold().strip(), dep.version.casefold().strip())
        if dedup_key in existing_tech_keys:
            continue

        evd_id = Id(allocator.new("EVD"))
        dep_hash = str(
            stable_hash(dep.ecosystem, dep.package_name.casefold(), dep.version, dep.manifest_file)
        ).lower()
        art_ref = f"manifest-dep-{dep_hash}"

        payload = {
            "schema": "websecuritycheck.manifest_dependency_seed.v1",
            "assessment_id": request.target_model.assessment_id,
            "ecosystem": dep.ecosystem,
            "package_name": dep.package_name,
            "version": dep.version,
            "manifest_file": dep.manifest_file,
        }
        content_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        sha256_hash = hashlib.sha256(content_bytes).hexdigest()

        evd_record = EvidenceArtifactRecord(
            evidence_id=evd_id,
            assessment_id=request.target_model.assessment_id,
            artifact_type=ArtifactType.SOURCE_ARTIFACT,
            artifact_ref=art_ref,
            sha256_hash=sha256_hash,
            size_bytes=len(content_bytes),
            media_type="application/json",
            captured_at=capture_time,
            source_tool_id=_MANIFEST_PRODUCER_ID,
            provenance={
                "source_repository_ref": rules.source_repository_ref,
                "source_repo_path": str(repo_root),
                "source_revision": snapshot.source_revision,
                "source_tree_sha256": snapshot.tree_sha256,
                "derivation_modality": "dependency_manifest_extraction",
            },
            metadata={
                "ecosystem": dep.ecosystem,
                "package_name": dep.package_name,
                "version": dep.version,
                "manifest_file": dep.manifest_file,
            },
        )

        tech_record = TechnologyRecord(
            category=_infer_technology_category(dep.package_name),
            name=dep.package_name,
            version=dep.version,
            evidence_refs=[evd_id],
        )

        existing_tech_keys.add(dedup_key)
        seeded_techs.append(tech_record)
        evidence_records.append(evd_record)

    if not seeded_techs:
        return ManifestTechSeedingResult(
            seeded_request=request,
            seeded_technologies=(),
            analysis_evidence_records=(),
            limitations=extracted.limitations,
            warnings=extracted.warnings,
        )

    updated_target_model = request.target_model.model_copy(
        update={
            "technologies": [*request.target_model.technologies, *seeded_techs],
            "revision": request.target_model.revision + 1,
        }
    )
    seeded_request = request.model_copy(
        update={
            "target_model": updated_target_model,
            "evidence_records": [*request.evidence_records, *evidence_records],
        }
    )

    return ManifestTechSeedingResult(
        seeded_request=seeded_request,
        seeded_technologies=tuple(seeded_techs),
        analysis_evidence_records=tuple(evidence_records),
        limitations=extracted.limitations,
        warnings=extracted.warnings,
    )


__all__ = [
    "ManifestDependency",
    "ManifestExtractionResult",
    "ManifestTechSeedingResult",
    "extract_dependency_manifests",
    "seed_manifest_technologies",
]
