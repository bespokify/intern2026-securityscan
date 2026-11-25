"""Module 3 validation capability adapters and deterministic proof verifiers."""

from .dalfox_adapter import DalfoxDetectionAdapter
from .executor import ValidationPlanExecutor
from .http_baseline import HttpBaselineAdapter
from .models import (
    SUPPORTED_BROWSER_XSS_LOCATIONS,
    SUPPORTED_CVE_LOCATIONS,
    SUPPORTED_SQLI_LOCATIONS,
    SUPPORTED_XSS_DETECTION_LOCATIONS,
    BrowserInteractionCapabilityInput,
    BrowserInteractionCapabilityOutput,
    CapabilityExecutionStatus,
    CveSafeCheckCapabilityInput,
    CveSafeCheckCapabilityOutput,
    DetectionStatus,
    HttpRequestCapabilityInput,
    HttpRequestCapabilityOutput,
    PlanExecutionResult,
    ReflectionContext,
    RiskProfile,
    SqliDetectionCapabilityInput,
    SqliDetectionCapabilityOutput,
    SQLiProof,
    SQLiTechnique,
    TemplateProof,
    TestCaseExecutionRecord,
    ValidationOutcome,
    XssDetectionCapabilityInput,
    XssDetectionCapabilityOutput,
    XSSProof,
)
from .nuclei_adapter import NucleiCveAdapter
from .playwright_adapter import PlaywrightXssAdapter
from .resolvers import (
    InMemoryRequestMaterializer,
    MaterializedRequest,
    RequestMaterializerProtocol,
    ResolvedAuthContext,
)
from .sqlmap_adapter import SqlmapDetectionAdapter
from .verifier import (
    verify_browser_xss_proofs,
    verify_cve_safe_check_proofs,
    verify_sqli_proofs,
    verify_xss_detection_proofs,
)

__all__ = [
    "SUPPORTED_BROWSER_XSS_LOCATIONS",
    "SUPPORTED_CVE_LOCATIONS",
    "SUPPORTED_SQLI_LOCATIONS",
    "SUPPORTED_XSS_DETECTION_LOCATIONS",
    "BrowserInteractionCapabilityInput",
    "BrowserInteractionCapabilityOutput",
    "CapabilityExecutionStatus",
    "CveSafeCheckCapabilityInput",
    "CveSafeCheckCapabilityOutput",
    "DalfoxDetectionAdapter",
    "DetectionStatus",
    "HttpBaselineAdapter",
    "HttpRequestCapabilityInput",
    "HttpRequestCapabilityOutput",
    "InMemoryRequestMaterializer",
    "MaterializedRequest",
    "NucleiCveAdapter",
    "PlanExecutionResult",
    "PlaywrightXssAdapter",
    "ReflectionContext",
    "RequestMaterializerProtocol",
    "ResolvedAuthContext",
    "RiskProfile",
    "SQLiProof",
    "SQLiTechnique",
    "SqliDetectionCapabilityInput",
    "SqliDetectionCapabilityOutput",
    "SqlmapDetectionAdapter",
    "TemplateProof",
    "TestCaseExecutionRecord",
    "ValidationOutcome",
    "ValidationPlanExecutor",
    "XSSProof",
    "XssDetectionCapabilityInput",
    "XssDetectionCapabilityOutput",
    "verify_browser_xss_proofs",
    "verify_cve_safe_check_proofs",
    "verify_sqli_proofs",
    "verify_xss_detection_proofs",
]
