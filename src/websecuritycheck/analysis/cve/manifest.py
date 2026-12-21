"""Fail-closed dependency manifest extractor and technology seeder for Module 2."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Set
from datetime import UTC, datetime
from pathlib import Path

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
)
from .manifest_parsers import (
    ManifestDependency as ManifestDependency,
)
from .manifest_parsers import (
    _parse_package_json as _parse_package_json,
)
from .manifest_parsers import (
    _parse_package_lock as _parse_package_lock,
)
from .manifest_parsers import (
    _parse_pipfile_lock as _parse_pipfile_lock,
)
from .manifest_parsers import (
    _parse_poetry_lock as _parse_poetry_lock,
)
from .manifest_parsers import (
    _parse_pyproject_toml as _parse_pyproject_toml,
)
from .manifest_parsers import (
    _parse_python_requirement_spec as _parse_python_requirement_spec,
)
from .manifest_parsers import (
    _parse_requirements_txt as _parse_requirements_txt,
)
from .manifest_parsers import (
    _parse_yarn_lock as _parse_yarn_lock,
)
from .version_matcher import parse_bounded_semver_interval

_DEFAULT_MAX_MANIFEST_BYTES = 5_000_000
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
