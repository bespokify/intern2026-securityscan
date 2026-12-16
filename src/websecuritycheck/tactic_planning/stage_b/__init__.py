"""Stage B - per-hypothesis validation planning.

Combine one guarded hypothesis, the active tactic, and trusted target context
into a structured, admitted test plan for Module 3 - or a typed non-READY result
explaining why no plan was produced.
"""

from __future__ import annotations

from .coordinator import prepare_sql_injection_plan, prepare_validation_plan
from .handoff import build_m3_handoff, render_report_html
from .models import (
    ExecutionLimits,
    GuardedHypothesisContext,
    PlanningContext,
    PlanningPreparationError,
    PlanningPreparationResult,
    PlanningStage,
    PlanningStatus,
    ResolvedRequestTemplate,
    StopCondition,
    StructuredTestPlan,
    TacticRef,
    TargetBinding,
    TestCase,
    TestCaseDraft,
    TestPlanDraft,
)
from .planner import (
    PROMPT_VERSION,
    DefaultRequestTemplateResolver,
    FakePlanner,
    Planner,
    PlannerError,
    RequestTemplateResolver,
    StrandsPlanner,
    prompt_for,
)
from .refinement import (
    MAX_REFINEMENTS,
    MIN_REMAINING_BUDGET,
    PlanExecutor,
    RefinementConfig,
    RefinementOutcome,
    run_with_refinement,
)
from .report import format_test_plan
from .validation import assemble_plan, validate_plan

__all__ = [
    "MAX_REFINEMENTS",
    "MIN_REMAINING_BUDGET",
    "PROMPT_VERSION",
    "DefaultRequestTemplateResolver",
    "ExecutionLimits",
    "FakePlanner",
    "GuardedHypothesisContext",
    "PlanExecutor",
    "Planner",
    "PlannerError",
    "PlanningContext",
    "PlanningPreparationError",
    "PlanningPreparationResult",
    "PlanningStage",
    "PlanningStatus",
    "RefinementConfig",
    "RefinementOutcome",
    "RequestTemplateResolver",
    "ResolvedRequestTemplate",
    "StopCondition",
    "StrandsPlanner",
    "StructuredTestPlan",
    "TacticRef",
    "TargetBinding",
    "TestCase",
    "TestCaseDraft",
    "TestPlanDraft",
    "assemble_plan",
    "build_m3_handoff",
    "format_test_plan",
    "prepare_sql_injection_plan",
    "prepare_validation_plan",
    "prompt_for",
    "render_report_html",
    "run_with_refinement",
    "validate_plan",
]
