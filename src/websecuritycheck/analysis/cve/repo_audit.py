"""Deterministic repository dependency CVE audit facade (offline cache + opt-in live OSV)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import Field

from websecuritycheck.domain.models import StrictModel
from websecuritycheck.policy.redaction import redact_text

from .manifest import _infer_technology_category, extract_dependency_manifests
from .models import (
    CVEAdvisoryRecord,
    CVEProviderError,
    InjectionScopeStatus,
    InjectionSubtype,
    ProductMatchKind,
    VersionApplicability,
)
from .osv_provider import CachedOSVCVEProvider, LiveOSVCVEProvider
from .policy import InjectionScopePolicy
from .provider import AsyncVulnerabilityKnowledgePort, VulnerabilityKnowledgeProvider
from .version_matcher import (
    evaluate_interval_subset_applicability,
    evaluate_version_applicability,
    normalize_technology_fingerprint,
    parse_bounded_semver_interval,
)

CveSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
CveConfidence = Literal["HIGH", "MEDIUM", "LOW"]

_HIGH_DEFAULT_SUBTYPES = frozenset(
    {
        InjectionSubtype.SQL_INJECTION,
        InjectionSubtype.OS_COMMAND_INJECTION,
        InjectionSubtype.CODE_INJECTION,
        InjectionSubtype.SSTI,
        InjectionSubtype.NOSQL_INJECTION,
    }
)
_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}
_NON_NPM_PYPI_SEED_PRODUCTS = frozenset(
    {"wordpress", "php", "spring_framework", "spring_data_mongodb"}
)


class DependencyCveRecord(StrictModel):
    """Structured dependency CVE match produced by deterministic repository manifest auditing."""

    cve_id: str = Field(min_length=1)
    package_name: str = Field(min_length=1)
    package_version: str = Field(min_length=1)
    ecosystem: str = Field(min_length=1)
    manifest_file: str = Field(min_length=1)
    affected_range: str = Field(min_length=1)
    injection_subtype: str = Field(min_length=1)
    cwe_id: str = Field(min_length=1)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: CveSeverity = "HIGH"
    confidence: CveConfidence = "MEDIUM"
    is_exact_version: bool = True
    summary: str = Field(min_length=1)
    advisory_source: str = Field(min_length=1)
    advisory_url: str | None = None
    provider_name: str = Field(min_length=1)
    is_deploy_blocker: bool = False


class RepoCveAuditResult(StrictModel):
    """Aggregate result of deterministic repository dependency CVE scanning."""

    findings: tuple[DependencyCveRecord, ...] = ()
    scanned_dependencies: int = Field(default=0, ge=0)
    matched_products: int = Field(default=0, ge=0)
    warnings: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


def _derive_severity(
    adv: CVEAdvisoryRecord,
    subtype: InjectionSubtype,
) -> CveSeverity:
    if adv.cvss_score is not None:
        if adv.cvss_score >= 9.0:
            return "CRITICAL"
        if adv.cvss_score >= 7.0:
            return "HIGH"
        if adv.cvss_score >= 4.0:
            return "MEDIUM"
        return "LOW"
    return "HIGH" if subtype in _HIGH_DEFAULT_SUBTYPES else "MEDIUM"


def _derive_confidence(
    *,
    is_exact_version: bool,
    has_bounded_interval: bool,
    match_kind: ProductMatchKind,
    used_trusted_allowlist: bool,
) -> CveConfidence:
    if is_exact_version and match_kind == ProductMatchKind.EXACT and not used_trusted_allowlist:
        return "HIGH"
    if is_exact_version or (has_bounded_interval and match_kind == ProductMatchKind.EXACT):
        return "MEDIUM"
    return "LOW"


async def _resolve_product(
    provider: AsyncVulnerabilityKnowledgePort | VulnerabilityKnowledgeProvider,
    norm_name: str,
    category: Any,
) -> tuple[ProductMatchKind, Any]:
    if hasattr(provider, "aresolve_product"):
        return await provider.aresolve_product(norm_name, category)  # type: ignore[union-attr]
    return provider.resolve_product(norm_name, category)  # type: ignore[union-attr]


async def _query_advisories(
    provider: AsyncVulnerabilityKnowledgePort | VulnerabilityKnowledgeProvider,
    vendor: str,
    product: str,
) -> tuple[CVEAdvisoryRecord, ...]:
    if hasattr(provider, "aquery_by_product"):
        return tuple(await provider.aquery_by_product(vendor, product))  # type: ignore[union-attr]
    return tuple(provider.query_by_product(vendor, product))  # type: ignore[union-attr]


async def scan_repository_cves(
    repo_root: str | Path,
    *,
    live_osv: bool = False,
    timeout_seconds: float = 5.0,
    provider: AsyncVulnerabilityKnowledgePort | VulnerabilityKnowledgeProvider | None = None,
    scope_policy: InjectionScopePolicy | None = None,
    transport: Any = None,
) -> RepoCveAuditResult:
    """Scan dependency manifests in ``repo_root`` for known OWASP A05 Injection CVEs."""
    policy = scope_policy or InjectionScopePolicy()
    effective_provider: AsyncVulnerabilityKnowledgePort | VulnerabilityKnowledgeProvider
    if provider is not None:
        effective_provider = provider
    elif live_osv:
        effective_provider = LiveOSVCVEProvider(
            enable_live_osv=True,
            timeout_seconds=timeout_seconds,
            transport=transport,
            scope_policy=policy,
        )
    else:
        effective_provider = CachedOSVCVEProvider(scope_policy=policy)

    extracted = extract_dependency_manifests(repo_root)
    warnings: list[str] = list(extracted.warnings)
    limitations: list[str] = list(extracted.limitations)
    if not effective_provider.is_complete_source:
        limitations.append(
            "Offline OSV cache covers curated OWASP A05 Node.js/Python packages; "
            "zero matched CVEs never guarantees absence of uncatalogued vulnerabilities."
        )

    advisories_cache: dict[tuple[str, str], tuple[CVEAdvisoryRecord, ...]] = {}
    matched_products: set[tuple[str, str]] = set()
    seen_keys: set[tuple[str, str, str, str]] = set()
    records: list[DependencyCveRecord] = []

    for dep in extracted.dependencies:
        if not dep.version or not dep.version.strip():
            continue

        bounded_interval = (
            None if dep.is_exact_version else parse_bounded_semver_interval(dep.version)
        )
        if not dep.is_exact_version and bounded_interval is None:
            continue

        norm_name, norm_version = normalize_technology_fingerprint(dep.package_name, dep.version)
        if not norm_version:
            continue

        category = _infer_technology_category(dep.package_name)
        match_kind, product_entry = await _resolve_product(effective_provider, norm_name, category)
        if (
            match_kind in (ProductMatchKind.UNMAPPED, ProductMatchKind.AMBIGUOUS)
            or product_entry is None
        ):
            continue

        vp_key = (product_entry.vendor.casefold(), product_entry.product.casefold())
        eco_lookup = getattr(effective_provider, "ecosystem_package_for", None)
        if callable(eco_lookup):
            eco_pkg = eco_lookup(product_entry.vendor, product_entry.product)
            if eco_pkg is not None:
                if eco_pkg[0].casefold() != dep.ecosystem.casefold():
                    continue
            elif (
                dep.ecosystem.casefold() in {"npm", "pypi"}
                and product_entry.product.casefold() in _NON_NPM_PYPI_SEED_PRODUCTS
            ):
                continue

        matched_products.add(vp_key)
        if vp_key not in advisories_cache:
            try:
                advisories_cache[vp_key] = await _query_advisories(
                    effective_provider, product_entry.vendor, product_entry.product
                )
            except CVEProviderError as exc:
                warnings.append(
                    redact_text(
                        f"Skipped advisories for {dep.package_name}: {exc}",
                        max_chars=490,
                    )
                )
                advisories_cache[vp_key] = ()
                continue

        for adv in advisories_cache[vp_key]:
            scope_eval = policy.evaluate(adv)
            if scope_eval.status != InjectionScopeStatus.ALLOWED or scope_eval.subtype is None:
                continue

            try:
                if bounded_interval is not None:
                    app_status, _ = evaluate_interval_subset_applicability(
                        bounded_interval[0], bounded_interval[1], adv.affected_range
                    )
                else:
                    app_status, _ = evaluate_version_applicability(
                        norm_version, adv.affected_range, scheme=product_entry.version_scheme
                    )
            except CVEProviderError as exc:
                warnings.append(
                    f"Skipped {adv.cve_id} for {dep.package_name} {dep.version}: {exc}"
                )
                continue
            if app_status != VersionApplicability.AFFECTED:
                continue

            dedup_key = (
                dep.ecosystem.casefold(),
                dep.package_name.casefold(),
                dep.version.casefold(),
                adv.cve_id,
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            severity = _derive_severity(adv, scope_eval.subtype)
            confidence = _derive_confidence(
                is_exact_version=dep.is_exact_version,
                has_bounded_interval=bounded_interval is not None,
                match_kind=match_kind,
                used_trusted_allowlist=scope_eval.used_trusted_allowlist,
            )
            is_blocker = severity == "CRITICAL" and dep.is_exact_version and confidence == "HIGH"
            cwe_id = str(scope_eval.matched_cwe_id or adv.primary_cwe_id or "CWE-1395")

            records.append(
                DependencyCveRecord(
                    cve_id=str(adv.cve_id),
                    package_name=dep.package_name,
                    package_version=dep.version,
                    ecosystem=dep.ecosystem,
                    manifest_file=dep.manifest_file,
                    affected_range=adv.affected_range,
                    injection_subtype=scope_eval.subtype.value,
                    cwe_id=cwe_id,
                    cvss_score=adv.cvss_score,
                    severity=severity,
                    confidence=confidence,
                    is_exact_version=dep.is_exact_version,
                    summary=adv.summary,
                    advisory_source=adv.advisory_source,
                    advisory_url=adv.advisory_url,
                    provider_name=adv.provider_name,
                    is_deploy_blocker=is_blocker,
                )
            )

    provider_warnings = getattr(effective_provider, "warnings", ())
    if provider_warnings:
        warnings.extend(redact_text(str(w), max_chars=490) for w in provider_warnings)

    records.sort(
        key=lambda r: (
            _SEVERITY_ORDER.get(r.severity, 99),
            r.cve_id,
            r.package_name.casefold(),
            r.manifest_file,
        )
    )

    return RepoCveAuditResult(
        findings=tuple(records),
        scanned_dependencies=len(extracted.dependencies),
        matched_products=len(matched_products),
        warnings=tuple(dict.fromkeys(warnings)),
        limitations=tuple(dict.fromkeys(limitations)),
    )


__all__ = [
    "DependencyCveRecord",
    "RepoCveAuditResult",
    "scan_repository_cves",
]
