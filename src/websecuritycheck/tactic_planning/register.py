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

__all__ = ["SQLI_SPEC", "XSS_SPEC"]
