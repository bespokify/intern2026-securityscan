"""Register the built-in `CategorySpec`s.

Imported for its side effects (the `register_spec` calls at module load) the first
time `spec_for` is asked for a category. Kept separate from `category_spec` so that
module stays a dependency-free leaf: this is the one place that pulls the Stage A
and Stage B hook functions together into a spec, so it is the only module allowed
to import from both stages.
"""

from __future__ import annotations

from ..domain.analysis_models import VulnerabilityCategory
from .category_spec import CategorySpec, register_spec
from .stage_a import author as _author
from .stage_a import validation as _stage_a_validation
from .stage_a.models import CANONICAL_TACTIC_ID, CANONICAL_TACTIC_NAME
from .stage_a.wstg import WSTG_DOC_PATHS
from .stage_b import planner as _planner
from .stage_b import validation as _stage_b_validation

SQLI_SPEC = CategorySpec(
    category=VulnerabilityCategory.SQL_INJECTION,
    scope_token="SQL_INJECTION",
    canonical_tactic_id=CANONICAL_TACTIC_ID,
    canonical_tactic_name=CANONICAL_TACTIC_NAME,
    required_capabilities=("HTTP_REQUEST", "SQLI_DETECTION"),
    optional_capabilities=(),
    detection_capability_id="SQLI_DETECTION",
    wstg_bare_id="WSTG-INPV-05",
    wstg_versioned_id="WSTG-v42-INPV-05",
    required_wstg_reference="WSTG-v42-INPV-05",
    wstg_doc_path=WSTG_DOC_PATHS["WSTG-INPV-05"],
    not_authorized_code="E_SQLI_NOT_AUTHORIZED",
    author_prompt_version=_author.PROMPT_VERSION,
    planner_prompt_version=_planner.PROMPT_VERSION,
    author_system_prompt=_author.SYSTEM_PROMPT,
    planner_system_prompt=_planner.SYSTEM_PROMPT,
    safety_gate=_stage_a_validation.sqli_safety_gate,
    plan_shape_gate=_stage_b_validation.sqli_plan_shape_gate,
    capability_arguments=_stage_b_validation.sqli_capability_arguments,
    author_prompt_body=_author.sqli_author_prompt_body,
    planner_prompt_body=_planner.sqli_planner_prompt_body,
)

register_spec(SQLI_SPEC)


XSS_SPEC = CategorySpec(
    category=VulnerabilityCategory.XSS,
    scope_token="XSS",
    canonical_tactic_id="TACTIC-XSS-001",
    canonical_tactic_name="xss_testing",
    required_capabilities=("HTTP_REQUEST", "XSS_DETECTION"),
    optional_capabilities=("BROWSER_INTERACTION",),
    detection_capability_id="XSS_DETECTION",
    wstg_bare_id="WSTG-INPV-01",
    wstg_versioned_id="WSTG-v42-INPV-01",
    required_wstg_reference="WSTG-INPV-01",
    wstg_doc_path=WSTG_DOC_PATHS["WSTG-INPV-01"],
    not_authorized_code="E_XSS_NOT_AUTHORIZED",
    author_prompt_version="xss-author-v1",
    planner_prompt_version="xss-planner-v1",
    author_system_prompt=_author.XSS_SYSTEM_PROMPT,
    planner_system_prompt=_planner.XSS_SYSTEM_PROMPT,
    safety_gate=_stage_a_validation.xss_safety_gate,
    plan_shape_gate=_stage_b_validation.xss_plan_shape_gate,
    capability_arguments=_stage_b_validation.xss_capability_arguments,
    author_prompt_body=_author.xss_author_prompt_body,
    planner_prompt_body=_planner.xss_planner_prompt_body,
)

register_spec(XSS_SPEC)


# --------------------------------------------------------------------------- #
# SAFE_HTTP_VERIFY categories (single-step, location-aware verification)
# --------------------------------------------------------------------------- #

CRLF_SPEC = CategorySpec(
    category=VulnerabilityCategory.CRLF_INJECTION,
    scope_token="CRLF_INJECTION",
    canonical_tactic_id="TACTIC-CRLF-001",
    canonical_tactic_name="crlf_testing",
    required_capabilities=("HTTP_REQUEST", "SAFE_HTTP_VERIFY"),
    optional_capabilities=(),
    detection_capability_id="SAFE_HTTP_VERIFY",
    wstg_bare_id="WSTG-INPV-15",
    wstg_versioned_id="WSTG-v42-INPV-15",
    required_wstg_reference="WSTG-v42-INPV-15",
    wstg_doc_path=WSTG_DOC_PATHS["WSTG-INPV-15"],
    not_authorized_code="E_CRLF_NOT_AUTHORIZED",
    author_prompt_version="crlf-author-v1",
    planner_prompt_version="safe-http-planner-v1",
    author_system_prompt=_author.make_safe_http_author_system_prompt(
        tactic_id="TACTIC-CRLF-001",
        name="crlf_testing",
        scope_token="CRLF_INJECTION",
        wstg_reference="WSTG-v42-INPV-15",
        verify_mode="CRLF_HEADER_INJECTION",
        vulnerability_label="HTTP response-header (CRLF) injection",
    ),
    planner_system_prompt=_planner.SAFE_HTTP_SYSTEM_PROMPT,
    safety_gate=_stage_a_validation.safe_http_safety_gate,
    plan_shape_gate=_stage_b_validation.safe_http_plan_shape_gate,
    capability_arguments=_stage_b_validation.safe_http_capability_arguments,
    author_prompt_body=_author.safe_http_author_prompt_body,
    planner_prompt_body=_planner.safe_http_planner_prompt_body,
    detection_verify_mode="CRLF_HEADER_INJECTION",
)

register_spec(CRLF_SPEC)


CODE_SPEC = CategorySpec(
    category=VulnerabilityCategory.CODE_INJECTION,
    scope_token="CODE_INJECTION",
    canonical_tactic_id="TACTIC-CODE-INJ-001",
    canonical_tactic_name="code_injection_testing",
    required_capabilities=("HTTP_REQUEST", "SAFE_HTTP_VERIFY"),
    optional_capabilities=(),
    detection_capability_id="SAFE_HTTP_VERIFY",
    wstg_bare_id="WSTG-INPV-11",
    wstg_versioned_id="WSTG-v42-INPV-11",
    required_wstg_reference="WSTG-v42-INPV-11",
    wstg_doc_path=WSTG_DOC_PATHS["WSTG-INPV-11"],
    not_authorized_code="E_CODE_NOT_AUTHORIZED",
    author_prompt_version="code-author-v1",
    planner_prompt_version="safe-http-planner-v1",
    author_system_prompt=_author.make_safe_http_author_system_prompt(
        tactic_id="TACTIC-CODE-INJ-001",
        name="code_injection_testing",
        scope_token="CODE_INJECTION",
        wstg_reference="WSTG-v42-INPV-11",
        verify_mode="CODE_EVAL_ARITHMETIC",
        vulnerability_label="server-side code injection",
    ),
    planner_system_prompt=_planner.SAFE_HTTP_SYSTEM_PROMPT,
    safety_gate=_stage_a_validation.safe_http_safety_gate,
    plan_shape_gate=_stage_b_validation.safe_http_plan_shape_gate,
    capability_arguments=_stage_b_validation.safe_http_capability_arguments,
    author_prompt_body=_author.safe_http_author_prompt_body,
    planner_prompt_body=_planner.safe_http_planner_prompt_body,
    detection_verify_mode="CODE_EVAL_ARITHMETIC",
)

register_spec(CODE_SPEC)


SSTI_SPEC = CategorySpec(
    category=VulnerabilityCategory.SSTI,
    scope_token="SSTI",
    canonical_tactic_id="TACTIC-SSTI-001",
    canonical_tactic_name="ssti_testing",
    required_capabilities=("HTTP_REQUEST", "SAFE_HTTP_VERIFY"),
    optional_capabilities=(),
    detection_capability_id="SAFE_HTTP_VERIFY",
    wstg_bare_id="WSTG-INPV-18",
    wstg_versioned_id="WSTG-v42-INPV-18",
    required_wstg_reference="WSTG-v42-INPV-18",
    wstg_doc_path=WSTG_DOC_PATHS["WSTG-INPV-18"],
    not_authorized_code="E_SSTI_NOT_AUTHORIZED",
    author_prompt_version="ssti-author-v1",
    planner_prompt_version="safe-http-planner-v1",
    author_system_prompt=_author.make_safe_http_author_system_prompt(
        tactic_id="TACTIC-SSTI-001",
        name="ssti_testing",
        scope_token="SSTI",
        wstg_reference="WSTG-v42-INPV-18",
        verify_mode="SSTI_ARITHMETIC",
        vulnerability_label="server-side template injection (SSTI)",
    ),
    planner_system_prompt=_planner.SAFE_HTTP_SYSTEM_PROMPT,
    safety_gate=_stage_a_validation.safe_http_safety_gate,
    plan_shape_gate=_stage_b_validation.safe_http_plan_shape_gate,
    capability_arguments=_stage_b_validation.safe_http_capability_arguments,
    author_prompt_body=_author.safe_http_author_prompt_body,
    planner_prompt_body=_planner.safe_http_planner_prompt_body,
    detection_verify_mode="SSTI_ARITHMETIC",
)

register_spec(SSTI_SPEC)


NOSQL_SPEC = CategorySpec(
    category=VulnerabilityCategory.NOSQL_INJECTION,
    scope_token="NOSQL_INJECTION",
    canonical_tactic_id="TACTIC-NOSQL-001",
    canonical_tactic_name="nosql_testing",
    required_capabilities=("HTTP_REQUEST", "SAFE_HTTP_VERIFY"),
    optional_capabilities=(),
    detection_capability_id="SAFE_HTTP_VERIFY",
    wstg_bare_id="WSTG-INPV-05",
    wstg_versioned_id="WSTG-v42-INPV-05",
    required_wstg_reference="WSTG-v42-INPV-05",
    wstg_doc_path=WSTG_DOC_PATHS["WSTG-INPV-05"],
    not_authorized_code="E_NOSQL_NOT_AUTHORIZED",
    author_prompt_version="nosql-author-v1",
    planner_prompt_version="safe-http-planner-v1",
    author_system_prompt=_author.make_safe_http_author_system_prompt(
        tactic_id="TACTIC-NOSQL-001",
        name="nosql_testing",
        scope_token="NOSQL_INJECTION",
        wstg_reference="WSTG-v42-INPV-05",
        verify_mode="NOSQL_OPERATOR_DIFF",
        vulnerability_label="NoSQL injection",
    ),
    planner_system_prompt=_planner.SAFE_HTTP_SYSTEM_PROMPT,
    safety_gate=_stage_a_validation.safe_http_safety_gate,
    plan_shape_gate=_stage_b_validation.safe_http_plan_shape_gate,
    capability_arguments=_stage_b_validation.safe_http_capability_arguments,
    author_prompt_body=_author.safe_http_author_prompt_body,
    planner_prompt_body=_planner.safe_http_planner_prompt_body,
    detection_verify_mode="NOSQL_OPERATOR_DIFF",
)

register_spec(NOSQL_SPEC)

__all__ = [
    "CODE_SPEC",
    "CRLF_SPEC",
    "NOSQL_SPEC",
    "SQLI_SPEC",
    "SSTI_SPEC",
    "XSS_SPEC",
]
