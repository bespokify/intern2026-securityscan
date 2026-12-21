"""Unit tests for fail-closed dependency manifest extraction and technology seeding."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

from websecuritycheck.analysis.cve.manifest import (
    ManifestExtractionResult,
    ManifestTechSeedingResult,
    extract_dependency_manifests,
    seed_manifest_technologies,
)
from websecuritycheck.domain.analysis_models import Module2AnalysisRequest
from websecuritycheck.domain.enums import (
    ArtifactType,
    TechnologyCategory,
    TestingMode,
)
from websecuritycheck.domain.models import (
    EndpointDefinition,
    Id,
    TargetModel,
    TechnologyRecord,
)
from websecuritycheck.identity import stable_hash
from websecuritycheck.recon.endpoints import normalize_method, normalize_origin, normalize_path

from .fixtures import (
    FIXED_TIME,
    make_evidence_record,
    make_scope_rules,
    make_technology_record,
)


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="m2_manifest_") as td:
        yield Path(td).resolve()


def _make_manifest_request(
    repo_root: Path | None,
    *,
    testing_mode: TestingMode = TestingMode.GRAYBOX,
    technologies: list[TechnologyRecord] | None = None,
    source_repository_ref: str | None = None,
) -> Module2AnalysisRequest:
    repo_str = str(repo_root) if repo_root is not None else None
    approved_ref = source_repository_ref if source_repository_ref is not None else repo_str

    origin = normalize_origin("https://app.lab.local")
    path = normalize_path("/api/health")
    method = normalize_method("GET")
    ep = EndpointDefinition(
        endpoint_id=stable_hash(origin, path, method),
        origin=origin,
        path=path,
        method=method,
        evidence_refs=[Id("EVD-001")],
    )
    target_model = TargetModel(
        target_id=Id("TGT-001"),
        assessment_id=Id("ASM-001"),
        last_updated=FIXED_TIME,
        technologies=list(technologies) if technologies is not None else [],
        endpoints=[ep],
        scope_rules=make_scope_rules(
            testing_mode=testing_mode,
            source_repository_ref=approved_ref,
        ),
    )
    return Module2AnalysisRequest(
        target_model=target_model,
        observations=[],
        evidence_records=[make_evidence_record("EVD-001")],
        source_repo_path=repo_str,
    )


def test_extract_dependency_manifests_parses_npm_and_python_exact_versions(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"express": "4.17.1", "lodash": "^4.17.20", "ejs": "~3.1.6"}}',
        encoding="utf-8",
    )
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {'
        '"": {"name": "demo", "version": "1.0.0"}, '
        '"node_modules/lodash": {"version": "4.17.20"}, '
        '"node_modules/@scope/pkg": {"version": "2.3.4"}'
        "}}",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "Django==3.2.12\n"
        "flask>=2.0.0\n"
        "# comment line\n"
        "-r other.txt\n"
        "Jinja2[i18n]==3.0.3 ; python_version >= '3.8'\n"
        "requests==2.31.*  # wildcard not exact\n",
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\n'
        'dependencies = [\n'
        '  "lxml==4.9.1",\n'
        '  "sqlalchemy>=1.4,<2.0",\n'
        '  "mako==1.2.1; sys_platform != \'win32\'",\n'
        "]\n",
        encoding="utf-8",
    )

    res = extract_dependency_manifests(tmp_path)
    assert isinstance(res, ManifestExtractionResult)
    exact = {
        (d.ecosystem, d.package_name.lower(), d.version)
        for d in res.dependencies
        if d.is_exact_version
    }
    assert ("npm", "express", "4.17.1") in exact
    assert ("npm", "lodash", "4.17.20") in exact
    assert ("npm", "@scope/pkg", "2.3.4") in exact
    assert ("PyPI", "django", "3.2.12") in exact
    assert ("PyPI", "jinja2", "3.0.3") in exact
    assert ("PyPI", "lxml", "4.9.1") in exact
    assert ("PyPI", "mako", "1.2.1") in exact

    # Range specifiers must NOT be promoted to exact versions
    assert not any(
        d.package_name.lower() == "flask" and d.is_exact_version for d in res.dependencies
    )
    assert not any(d.package_name.lower() == "ejs" and d.is_exact_version for d in res.dependencies)
    assert not any(
        d.package_name.lower() == "sqlalchemy" and d.is_exact_version for d in res.dependencies
    )
    assert not any(
        d.package_name.lower() == "requests" and d.is_exact_version for d in res.dependencies
    )


def test_extract_dependency_manifests_supports_lockfile_v1(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 1, "dependencies": {'
        '"vm2": {"version": "3.9.17", "dependencies": {"acorn": {"version": "8.8.1"}}}'
        "}}",
        encoding="utf-8",
    )
    res = extract_dependency_manifests(tmp_path)
    exact = {
        (d.ecosystem, d.package_name.lower(), d.version)
        for d in res.dependencies
        if d.is_exact_version
    }
    assert ("npm", "vm2", "3.9.17") in exact
    assert ("npm", "acorn", "8.8.1") in exact


def test_extract_dependency_manifests_fails_closed_on_corrupt_and_oversized_files(
    tmp_path: Path,
) -> None:
    (tmp_path / "package.json").write_text("{broken json", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[invalid = toml", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("Django==3.2.12\n" * 200, encoding="utf-8")

    res = extract_dependency_manifests(tmp_path, max_bytes=1024)
    assert res.dependencies == ()
    assert len(res.warnings) >= 3


def test_extract_dependency_manifests_fails_closed_on_missing_dir(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    res = extract_dependency_manifests(missing)
    assert res.dependencies == ()
    assert len(res.limitations) >= 1


def test_extract_dependency_manifests_rejects_symlink_escape(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_pkg = outside / "package.json"
    secret_pkg.write_text('{"dependencies": {"express": "4.17.1"}}', encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    link_path = repo / "package.json"
    try:
        os.symlink(secret_pkg, link_path)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation requires elevated privileges on this Windows host")

    res = extract_dependency_manifests(repo)
    assert res.dependencies == ()
    assert any("symlink" in w.lower() for w in res.warnings)


def test_seed_manifest_technologies_fails_closed_in_blackbox_and_missing_repo(
    tmp_path: Path,
) -> None:
    (tmp_path / "requirements.txt").write_text("Django==3.2.12\n", encoding="utf-8")

    blackbox_req = _make_manifest_request(None, testing_mode=TestingMode.BLACKBOX)
    bb_res = seed_manifest_technologies(blackbox_req)
    assert isinstance(bb_res, ManifestTechSeedingResult)
    assert bb_res.seeded_technologies == ()
    assert bb_res.analysis_evidence_records == ()
    assert bb_res.seeded_request is blackbox_req
    assert len(bb_res.limitations) >= 1

    no_repo_req = _make_manifest_request(None, testing_mode=TestingMode.GRAYBOX)
    nr_res = seed_manifest_technologies(no_repo_req)
    assert nr_res.seeded_technologies == ()
    assert nr_res.seeded_request is no_repo_req
    assert len(nr_res.limitations) >= 1


def test_seed_manifest_technologies_grounds_exact_deps_deduplicates_and_is_immutable(
    tmp_path: Path,
) -> None:
    (tmp_path / "requirements.txt").write_text(
        "Django==3.2.12\nJinja2==2.10.0\nflask>=2.0.0\n", encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"vm2": "3.9.17", "lodash": "^4.17.20"}}', encoding="utf-8"
    )

    existing_django = make_technology_record("Django", "3.2.12", TechnologyCategory.FRAMEWORK)
    req = _make_manifest_request(tmp_path, technologies=[existing_django])
    orig_tech_count = len(req.target_model.technologies)
    orig_evd_count = len(req.evidence_records)

    res = seed_manifest_technologies(req, existing_evidence_ids={"EVD-001", "EVD-002"})

    # Request must NOT be mutated in place
    assert len(req.target_model.technologies) == orig_tech_count
    assert len(req.evidence_records) == orig_evd_count

    # Django 3.2.12 already existed -> deduplicated; flask & lodash are ranges -> skipped
    seeded_pairs = {(t.name.lower(), t.version) for t in res.seeded_technologies}
    assert seeded_pairs == {("jinja2", "2.10.0"), ("vm2", "3.9.17")}

    # Grounded with SOURCE_ARTIFACT evidence records, no EVD ID collisions
    assert len(res.analysis_evidence_records) == 2
    for evd in res.analysis_evidence_records:
        assert evd.artifact_type == ArtifactType.SOURCE_ARTIFACT
        assert evd.evidence_id not in {"EVD-001", "EVD-002"}
        assert evd.artifact_ref.startswith("manifest-dep-")
        assert "/" not in evd.artifact_ref and "\\" not in evd.artifact_ref
        assert len(evd.sha256_hash) == 64

    # Seeded technologies reference the new evidence records in seeded_request
    all_evd_ids = {e.evidence_id for e in res.seeded_request.evidence_records}
    for tech in res.seeded_technologies:
        assert len(tech.evidence_refs) == 1
        assert tech.evidence_refs[0] in all_evd_ids

    # Deterministic SHA-256 across repeated invocations
    res2 = seed_manifest_technologies(req, existing_evidence_ids={"EVD-001", "EVD-002"})
    assert [e.sha256_hash for e in res.analysis_evidence_records] == [
        e.sha256_hash for e in res2.analysis_evidence_records
    ]
    assert [e.artifact_ref for e in res.analysis_evidence_records] == [
        e.artifact_ref for e in res2.analysis_evidence_records
    ]


def test_extract_dependency_manifests_supports_poetry_pipfile_and_yarn_lock(tmp_path: Path) -> None:
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "Django"\nversion = "3.2.12"\n\n'
        '[[package]]\nname = "PyYAML"\nversion = "5.3.1"\n',
        encoding="utf-8",
    )
    (tmp_path / "pyproject.toml").write_text(
        '[tool.poetry.dependencies]\npython = "^3.11"\n'
        'jinja2 = "3.0.1"\n'
        'lxml = { version = "4.6.2", optional = true }\n',
        encoding="utf-8",
    )
    (tmp_path / "Pipfile.lock").write_text(
        '{"default": {"sqlalchemy": {"version": "==1.2.17"}}}',
        encoding="utf-8",
    )
    (tmp_path / "yarn.lock").write_text(
        'ejs@^2.5.6:\n  version "2.7.4"\n'
        '"@scope/pkg@npm:^1.0.0":\n  version "1.2.3"\n',
        encoding="utf-8",
    )

    res = extract_dependency_manifests(tmp_path)
    exact = {
        (d.ecosystem, d.package_name.lower(), d.version)
        for d in res.dependencies
        if d.is_exact_version
    }
    assert ("PyPI", "django", "3.2.12") in exact
    assert ("PyPI", "pyyaml", "5.3.1") in exact
    assert ("PyPI", "jinja2", "3.0.1") in exact
    assert ("PyPI", "lxml", "4.6.2") in exact
    assert ("PyPI", "sqlalchemy", "1.2.17") in exact
    assert ("npm", "ejs", "2.7.4") in exact
    assert ("npm", "@scope/pkg", "1.2.3") in exact


def test_bounded_semver_subset_matching_zero_fp_and_curated_cache(tmp_path: Path) -> None:
    from websecuritycheck.analysis.cve import CachedOSVCVEProvider, extract_cve_candidates
    from websecuritycheck.analysis.cve.models import VersionApplicability
    from websecuritycheck.analysis.cve.version_matcher import (
        evaluate_interval_subset_applicability,
        parse_bounded_semver_interval,
    )

    # "^2.5.6" -> [2.5.6, 3.0.0) strictly inside ">=2.0.0, <3.1.7"
    lo, hi = parse_bounded_semver_interval("^2.5.6")
    assert (lo, hi) == ((2, 5, 6), (3, 0, 0))
    status, _ = evaluate_interval_subset_applicability(lo, hi, ">=2.0.0, <3.1.7")
    assert status == VersionApplicability.AFFECTED

    # "^4.15.4" -> [4.15.4, 5.0.0) is NOT strictly inside ">=4.0.0, <4.19.2" -> UNKNOWN (0 FP)
    lo2, hi2 = parse_bounded_semver_interval("^4.15.4")
    status2, _ = evaluate_interval_subset_applicability(lo2, hi2, ">=4.0.0, <4.19.2")
    assert status2 == VersionApplicability.UNKNOWN

    (tmp_path / "package.json").write_text(
        '{"dependencies": {"ejs": "^2.5.6", "express": "^4.15.4", "sanitize-html": "1.4.2"}}',
        encoding="utf-8",
    )
    req = _make_manifest_request(tmp_path)
    seeded = seed_manifest_technologies(req, include_bounded_ranges=True)
    result = extract_cve_candidates(seeded.seeded_request, provider=CachedOSVCVEProvider())
    cve_ids = {c.cve_id for c in result.cve_candidates}
    assert "CVE-2022-29078" in cve_ids
    assert "CVE-2021-26539" in cve_ids
    assert "CVE-2024-29041" not in cve_ids
