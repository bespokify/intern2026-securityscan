"""Bridge Stage B plans + Module 3 execution into the pre-deploy report.

This is the Partner-zone glue that sits between the planning vertical and the
SDK's `predeploy.build_predeploy_report`. For each admitted plan it runs Module 3
through the one-shot refinement pass, derives the report metadata from the guarded
hypothesis, de-duplicates confirmations that land on the same input under
different labels into a single finding, and hands the result set to the SDK
aggregator (and, optionally, the artifact writer).

Why the de-duplication matters: a single arithmetic probe can satisfy both
`SSTI_ARITHMETIC` and `CODE_EVAL_ARITHMETIC`, so one vulnerable `?expr=` endpoint
can be CONFIRMED under two categories. That is one bug a developer must fix once,
not two - so same (endpoint, parameter) confirmations are merged into one finding
whose category carries every label, with their budgets summed.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..domain.analysis_models import VulnerabilityCategory
from ..predeploy import build_predeploy_report, write_predeploy_artifacts
from ..validation.models import ValidationOutcome
from .category_spec import spec_for
from .stage_b.refinement import RefinementConfig, RefinementOutcome, run_with_refinement

if TYPE_CHECKING:
    from ..results.predeploy import ConfigFinding, PreDeployScanReport
    from ..triage.models import CanaryRunResult
    from ..validation.models import PlanExecutionResult
    from .category_spec import CategorySpec
    from .stage_b.models import PlanningContext, StructuredTestPlan
    from .stage_b.planner import Planner
    from .stage_b.refinement import PlanExecutor

#: CWE per category for the report / SARIF rule id. Falls back to CWE-74 (the
#: OWASP A05 Injection parent) for anything unmapped.
CATEGORY_CWE: dict[VulnerabilityCategory, str] = {
    VulnerabilityCategory.SQL_INJECTION: "CWE-89",
    VulnerabilityCategory.XSS: "CWE-79",
    VulnerabilityCategory.OS_COMMAND_INJECTION: "CWE-78",
    VulnerabilityCategory.CODE_INJECTION: "CWE-94",
    VulnerabilityCategory.CRLF_INJECTION: "CWE-113",
    VulnerabilityCategory.SSTI: "CWE-1336",
    VulnerabilityCategory.NOSQL_INJECTION: "CWE-943",
    VulnerabilityCategory.LDAP_XPATH_ORM_INJECTION: "CWE-90",
}

#: Severity per category; HIGH unless a category is conventionally lower.
CATEGORY_SEVERITY: dict[VulnerabilityCategory, str] = {
    VulnerabilityCategory.CRLF_INJECTION: "MEDIUM",
}


@dataclass
class PlanToValidate:
    """One admitted Stage B plan plus the context needed to run and report it."""

    plan: StructuredTestPlan
    context: PlanningContext
    #: Optional override of the derived report metadata (category/cwe/.../line).
    meta: Mapping[str, Any] | None = None


@dataclass
class PredeployRunResult:
    """The aggregated report, where it was written, and per-plan refinement info."""

    report: PreDeployScanReport
    artifacts: dict[str, Path] = field(default_factory=dict)
    refinements: list[RefinementOutcome] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return self.report.exit_code


def report_meta_for(context: PlanningContext) -> dict[str, Any]:
    """Derive the pre-deploy report metadata for one plan from its context."""
    hypothesis = context.hypothesis
    category = hypothesis.vulnerability_category
    template = context.request_template
    endpoint = f"{template.origin}{template.path}"
    sink = context.sink
    return {
        "category": category.value,
        "cwe": CATEGORY_CWE.get(category, "CWE-74"),
        "severity": CATEGORY_SEVERITY.get(category, "HIGH"),
        "endpoint": endpoint,
        "parameter": context.input_candidate.parameter_name,
        "file_path": sink.file_path if sink is not None else None,
        "line": sink.start_line if sink is not None else None,
    }


def _merge_confirmed_by_input(
    executed: Sequence[tuple[PlanExecutionResult, dict[str, Any]]],
) -> list[tuple[PlanExecutionResult, dict[str, Any]]]:
    """Collapse CONFIRMED results on the same (endpoint, parameter) into one.

    Non-confirmed results and confirmations without a resolvable input pass
    through untouched (we never merge what we cannot prove is the same input).
    The surviving tuple keeps the first result's proof and sums the merged
    budgets, and its category lists every confirmed label.
    """
    out: list[tuple[PlanExecutionResult, dict[str, Any]]] = []
    index_by_key: dict[tuple[str, str], int] = {}

    for result, meta in executed:
        endpoint = meta.get("endpoint")
        parameter = meta.get("parameter")
        mergeable = (
            result.outcome == ValidationOutcome.CONFIRMED
            and isinstance(endpoint, str)
            and endpoint
            and isinstance(parameter, str)
            and parameter
        )
        if not mergeable:
            out.append((result, dict(meta)))
            continue

        key = (endpoint, parameter)
        existing = index_by_key.get(key)
        if existing is None:
            index_by_key[key] = len(out)
            out.append((result, dict(meta)))
            continue

        rep_result, rep_meta = out[existing]
        labels: list[str] = []
        candidate_labels = [
            *str(rep_meta.get("category", "")).split(" / "),
            str(meta.get("category", "")),
        ]
        for label in candidate_labels:
            label = label.strip()
            if label and label not in labels:
                labels.append(label)
        rep_meta = {
            **rep_meta,
            "category": " / ".join(labels),
            "refinement_applied": bool(rep_meta.get("refinement_applied"))
            or bool(meta.get("refinement_applied")),
        }
        rep_result = rep_result.model_copy(
            update={
                "estimated_requests_budget_used": rep_result.estimated_requests_budget_used
                + result.estimated_requests_budget_used
            }
        )
        out[existing] = (rep_result, rep_meta)

    return out


def build_report_from_executed(
    *,
    target_url: str,
    mode: str = "HYBRID",
    executed: Sequence[tuple[PlanExecutionResult, Mapping[str, Any]]],
    canary_result: CanaryRunResult | None = None,
    config_findings: Sequence[ConfigFinding | Mapping[str, Any]] = (),
    operational_errors: Sequence[str] = (),
    output_dir: str | Path | None = None,
    stem: str = "predeploy-report",
) -> PredeployRunResult:
    """Aggregate ALREADY-executed Module 3 results into the pre-deploy report.

    The counterpart to `run_and_report` for callers that have run Module 3
    themselves (e.g. the full M1->M2->M3 lab pipeline): same de-duplication and
    SDK aggregation, but no planning or execution happens here. Each tuple is a
    `PlanExecutionResult` with its report metadata (`report_meta_for` keys plus
    an optional `refinement_applied`).
    """
    merged = _merge_confirmed_by_input([(result, dict(meta)) for result, meta in executed])
    report = build_predeploy_report(
        target_url=target_url,
        mode=mode,
        m3_results=merged,
        canary_result=canary_result,
        config_findings=config_findings,
        operational_errors=operational_errors,
    )
    artifacts: dict[str, Path] = {}
    if output_dir is not None:
        artifacts = write_predeploy_artifacts(report, output_dir=output_dir, stem=stem)
    return PredeployRunResult(report=report, artifacts=artifacts, refinements=[])


def run_and_report(
    *,
    target_url: str,
    mode: str = "HYBRID",
    plans: Sequence[PlanToValidate],
    planner: Planner,
    executor: PlanExecutor,
    model_name: str,
    canary_result: CanaryRunResult | None = None,
    config_findings: Sequence[ConfigFinding | Mapping[str, Any]] = (),
    operational_errors: Sequence[str] = (),
    refinement_config: RefinementConfig | None = None,
    now: datetime | None = None,
    output_dir: str | Path | None = None,
    stem: str = "predeploy-report",
) -> PredeployRunResult:
    """Run Module 3 (+ one refinement) for every plan and build the report.

    When `output_dir` is given, the JSON + SARIF + HTML artifacts are written and
    their paths returned. Canary signals and config findings are forwarded to the
    SDK aggregator as potential/config findings; `report.exit_code` is the gate.
    """
    executed: list[tuple[PlanExecutionResult, dict[str, Any]]] = []
    refinements: list[RefinementOutcome] = []

    for item in plans:
        spec: CategorySpec = spec_for(item.context.hypothesis.vulnerability_category)
        outcome = run_with_refinement(
            plan=item.plan,
            context=item.context,
            planner=planner,
            executor=executor,
            model_name=model_name,
            spec=spec,
            now=now,
            config=refinement_config,
        )
        refinements.append(outcome)
        meta = dict(item.meta) if item.meta is not None else report_meta_for(item.context)
        meta["refinement_applied"] = outcome.refinement_applied
        executed.append((outcome.result, meta))

    merged = _merge_confirmed_by_input(executed)
    report = build_predeploy_report(
        target_url=target_url,
        mode=mode,
        m3_results=merged,
        canary_result=canary_result,
        config_findings=config_findings,
        operational_errors=operational_errors,
    )

    artifacts: dict[str, Path] = {}
    if output_dir is not None:
        artifacts = write_predeploy_artifacts(report, output_dir=output_dir, stem=stem)

    return PredeployRunResult(report=report, artifacts=artifacts, refinements=refinements)


__all__ = [
    "CATEGORY_CWE",
    "CATEGORY_SEVERITY",
    "PlanToValidate",
    "PredeployRunResult",
    "build_report_from_executed",
    "report_meta_for",
    "run_and_report",
]
