"""Module 2 Injection-Focused CVE Matching and Candidate Extraction."""

from __future__ import annotations

from .extractor import aextract_cve_candidates, extract_cve_candidates
from .manifest import (
    ManifestDependency,
    ManifestExtractionResult,
    ManifestTechSeedingResult,
    extract_dependency_manifests,
    seed_manifest_technologies,
)
from .models import (
    CPEProductEntry,
    CVEAdvisoryRecord,
    CVECorrelationMetadata,
    CVEEvaluationDiagnostic,
    CVEExtractionResult,
    CVEProviderError,
    InjectionScopeEvaluation,
    InjectionScopeStatus,
    InjectionSubtype,
    ProductMatchKind,
    TrustedInjectionClassification,
    VersionApplicability,
    VersionScheme,
)
from .osv_provider import (
    CachedOSVCVEProvider,
    LiveOSVCVEProvider,
    osv_record_to_advisories,
)
from .policy import (
    CONTEXT_DEPENDENT_CWES,
    DEFAULT_TRUSTED_INJECTION_CLASSIFICATIONS,
    DIRECT_INJECTION_CWES,
    EXCLUDED_CWES,
    InjectionScopePolicy,
)
from .provider import (
    AsyncVulnerabilityKnowledgePort,
    LocalSeedCVEProvider,
    VulnerabilityKnowledgeProvider,
)
from .repo_audit import (
    DependencyCveRecord,
    RepoCveAuditResult,
    scan_repository_cves,
)
from .version_matcher import (
    evaluate_version_applicability,
    normalize_technology_fingerprint,
)

__all__ = [
    "CONTEXT_DEPENDENT_CWES",
    "DEFAULT_TRUSTED_INJECTION_CLASSIFICATIONS",
    "DIRECT_INJECTION_CWES",
    "EXCLUDED_CWES",
    "AsyncVulnerabilityKnowledgePort",
    "CPEProductEntry",
    "CVEAdvisoryRecord",
    "CVECorrelationMetadata",
    "CVEEvaluationDiagnostic",
    "CVEExtractionResult",
    "CVEProviderError",
    "CachedOSVCVEProvider",
    "DependencyCveRecord",
    "InjectionScopeEvaluation",
    "InjectionScopePolicy",
    "InjectionScopeStatus",
    "InjectionSubtype",
    "LiveOSVCVEProvider",
    "LocalSeedCVEProvider",
    "ManifestDependency",
    "ManifestExtractionResult",
    "ManifestTechSeedingResult",
    "ProductMatchKind",
    "RepoCveAuditResult",
    "TrustedInjectionClassification",
    "VersionApplicability",
    "VersionScheme",
    "VulnerabilityKnowledgeProvider",
    "aextract_cve_candidates",
    "evaluate_version_applicability",
    "extract_cve_candidates",
    "extract_dependency_manifests",
    "normalize_technology_fingerprint",
    "osv_record_to_advisories",
    "scan_repository_cves",
    "seed_manifest_technologies",
]
