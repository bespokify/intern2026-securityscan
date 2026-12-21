"""Deterministic Module 3 executor for Stage B StructuredTestPlan handoff bundles."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import ExecutionPolicy

from ._outcomes import (
    build_refinement_feedback as _build_refinement_feedback,
)
from ._outcomes import (
    evaluate_browser_stops as _evaluate_browser_stops,
)
from ._outcomes import (
    evaluate_cve_stops as _evaluate_cve_stops,
)
from ._outcomes import (
    evaluate_http_stops as _evaluate_http_stops,
)
from ._outcomes import (
    evaluate_sqli_stops as _evaluate_sqli_stops,
)
from ._outcomes import (
    evaluate_xss_stops as _evaluate_xss_stops,
)
from ._outcomes import (
    resolve_final_outcome as _resolve_final_outcome,
)
from .dalfox_adapter import DalfoxDetectionAdapter
from .http_baseline import HttpBaselineAdapter
from .models import (
    SUPPORTED_BROWSER_XSS_LOCATIONS,
    SUPPORTED_CVE_LOCATIONS,
    SUPPORTED_SQLI_LOCATIONS,
    SUPPORTED_XSS_DETECTION_LOCATIONS,
    BrowserInteractionCapabilityInput,
    CapabilityExecutionStatus,
    CveSafeCheckCapabilityInput,
    DetectionStatus,
    HttpRequestCapabilityInput,
    HttpRequestCapabilityOutput,
    PlanExecutionResult,
    RiskProfile,
    SafeHttpProof,
    SafeHttpVerifyCapabilityInput,
    SafeHttpVerifyCapabilityOutput,
    SafeHttpVerifyMode,
    SqliDetectionCapabilityInput,
    SQLiProof,
    SQLiTechnique,
    TemplateProof,
    TestCaseExecutionRecord,
    UnauthAccessCapabilityInput,
    UnauthAccessCapabilityOutput,
    UnauthAccessMode,
    UnauthAccessProof,
    ValidationOutcome,
    XssDetectionCapabilityInput,
    XSSProof,
)
from .nuclei_adapter import NucleiCveAdapter
from .playwright_adapter import PlaywrightXssAdapter
from .registry import CapabilityRegistry
from .resolvers import (
    InMemoryRequestMaterializer,
    RequestMaterializerProtocol,
    latest_candidate_payload_ref_from_materializer,
)
from .safe_http_verify_adapter import SUPPORTED_SAFE_HTTP_LOCATIONS, SafeHttpVerifyAdapter
from .sqlmap_adapter import SqlmapDetectionAdapter
from .unauth_access_adapter import UnauthAccessAdapter


def _append_unique(target: list[Any], items: Sequence[Any]) -> None:
    for item in items:
        if item not in target:
            target.append(item)


@dataclass
class _PlanRunContext:
    """Mutable execution state for a single handoff plan run."""

    plan_id: str
    hypothesis_ref: str
    target_url: str
    method: str
    param_name: str
    param_location: InputLocation | None
    request_template_ref: str | None
    auth_ref: str | None
    resolved_cve: dict[str, Any]
    plan_caps: set[str]
    aggregate_budget: int
    baseline_output: HttpRequestCapabilityOutput | None = None
    baseline_refs: list[str] = field(default_factory=list)
    executed_ok: set[str] = field(default_factory=set)
    case_results: list[TestCaseExecutionRecord] = field(default_factory=list)
    all_proofs: list[
        SQLiProof | XSSProof | TemplateProof | SafeHttpProof | UnauthAccessProof
    ] = field(default_factory=list)
    all_artifacts: list[str] = field(default_factory=list)
    tested_techniques: list[SQLiTechnique] = field(default_factory=list)
    confirmed_techniques: list[SQLiTechnique] = field(default_factory=list)
    matched_template_ids: list[str] = field(default_factory=list)
    dbms_identified: str | None = None
    heuristic_seen: bool = False
    xss_tested: bool = False
    xss_needs_browser: bool = False
    xss_last_status: DetectionStatus | None = None
    xss_heuristic_unresolved: bool = False
    capabilities_executed: int = 0
    error_codes: list[str] = field(default_factory=list)
    stop_reason: str | None = None
    budget_used: int = 0

    def record_skip(
        self,
        tc_id: str,
        step_ref: str,
        cap_id: str,
        reason: str,
        *,
        triggered: list[str] | None = None,
    ) -> None:
        self.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id=cap_id,
                status="SKIPPED",
                skip_reason=reason,
                triggered_stop_conditions=list(triggered or ()),
            )
        )


def _validate_plan_location(
    *,
    plan_caps: set[str],
    param_location: InputLocation | None,
) -> str | None:
    """Return an unsupported stop_reason if param_location is incompatible with plan_caps."""

    is_endpoint_only = bool(plan_caps & {"CVE_SAFE_CHECK", "UNAUTH_ACCESS_CHECK"}) and not (
        plan_caps & {"SQLI_DETECTION", "XSS_DETECTION", "BROWSER_INTERACTION"}
    )
    if param_location is None:
        return None if is_endpoint_only else "MISSING_RESOLVED_TARGET"

    if "SQLI_DETECTION" in plan_caps and param_location not in SUPPORTED_SQLI_LOCATIONS:
        return f"UNSUPPORTED_LOCATION:{param_location.value}"

    if plan_caps & {"XSS_DETECTION", "BROWSER_INTERACTION"}:
        allowed_xss: set[InputLocation] = set()
        if "XSS_DETECTION" in plan_caps:
            allowed_xss |= set(SUPPORTED_XSS_DETECTION_LOCATIONS)
        if "BROWSER_INTERACTION" in plan_caps:
            allowed_xss |= set(SUPPORTED_BROWSER_XSS_LOCATIONS)
        if param_location not in allowed_xss:
            return f"UNSUPPORTED_LOCATION:{param_location.value}"
        return None

    if "CVE_SAFE_CHECK" in plan_caps:
        if param_location not in SUPPORTED_CVE_LOCATIONS:
            return f"UNSUPPORTED_LOCATION:{param_location.value}"
        return None

    if "SAFE_HTTP_VERIFY" in plan_caps:
        if param_location not in SUPPORTED_SAFE_HTTP_LOCATIONS:
            return f"UNSUPPORTED_LOCATION:{param_location.value}"
        return None

    if "UNAUTH_ACCESS_CHECK" in plan_caps:
        return None

    if param_location not in SUPPORTED_SQLI_LOCATIONS:
        return f"UNSUPPORTED_LOCATION:{param_location.value}"
    return None


class ValidationPlanExecutor:
    """Executes one Stage B ``build_m3_handoff`` bundle through Module 3 adapters."""

    def __init__(
        self,
        *,
        authorized_scope: Sequence[str] | None = None,
        policy: ExecutionPolicy | None = None,
        materializer: RequestMaterializerProtocol | None = None,
        http_adapter: HttpBaselineAdapter | None = None,
        sqli_adapter: SqlmapDetectionAdapter | None = None,
        xss_adapter: DalfoxDetectionAdapter | None = None,
        browser_adapter: PlaywrightXssAdapter | None = None,
        cve_adapter: NucleiCveAdapter | None = None,
        safe_http_adapter: SafeHttpVerifyAdapter | None = None,
        unauth_access_adapter: UnauthAccessAdapter | None = None,
        capability_registry: CapabilityRegistry | None = None,
    ) -> None:
        self._materializer = materializer or InMemoryRequestMaterializer()
        self._http_adapter = http_adapter or HttpBaselineAdapter(
            authorized_scope=authorized_scope,
            policy=policy,
            materializer=self._materializer,
        )
        self._sqli_adapter = sqli_adapter or SqlmapDetectionAdapter(
            authorized_scope=authorized_scope,
            policy=policy,
            materializer=self._materializer,
        )
        self._xss_adapter = xss_adapter or DalfoxDetectionAdapter(
            authorized_scope=authorized_scope,
            policy=policy,
            materializer=self._materializer,
        )
        self._browser_adapter = browser_adapter or PlaywrightXssAdapter(
            authorized_scope=authorized_scope,
            policy=policy,
            materializer=self._materializer,
        )
        self._cve_adapter = cve_adapter or NucleiCveAdapter(
            authorized_scope=authorized_scope,
            policy=policy,
            materializer=self._materializer,
        )
        self._safe_http_adapter = safe_http_adapter or SafeHttpVerifyAdapter(
            authorized_scope=authorized_scope,
            policy=policy,
            materializer=self._materializer,
        )
        self._unauth_access_adapter = unauth_access_adapter or UnauthAccessAdapter(
            authorized_scope=authorized_scope,
            policy=policy,
            materializer=self._materializer,
        )
        registry = (
            capability_registry.copy()
            if capability_registry is not None
            else CapabilityRegistry()
        )
        for cap_id, handler in (
            ("HTTP_REQUEST", self._execute_http_request),
            ("SQLI_DETECTION", self._execute_sqli_detection),
            ("XSS_DETECTION", self._execute_xss_detection),
            ("BROWSER_INTERACTION", self._execute_browser_interaction),
            ("CVE_SAFE_CHECK", self._execute_cve_safe_check),
            ("SAFE_HTTP_VERIFY", self._execute_safe_http_verify),
            ("UNAUTH_ACCESS_CHECK", self._execute_unauth_access_check),
        ):
            if registry.get(cap_id) is None:
                registry.register(cap_id, handler)
        self._registry = registry

    @property
    def capability_registry(self) -> CapabilityRegistry:
        return self._registry

    @property
    def materializer(self) -> RequestMaterializerProtocol:
        return self._materializer

    async def execute_handoff(self, handoff: dict[str, Any]) -> PlanExecutionResult:
        """Execute test cases sequentially, enforcing dependencies, budgets, and stop rules."""

        plan = handoff.get("plan") or {}
        plan_id = str(plan.get("plan_id") or "PLAN-000")
        hypothesis_ref = str(plan.get("hypothesis_ref") or "HYP-000")
        resolved = handoff.get("resolved_target") or {}
        endpoint = resolved.get("endpoint")
        target_input = resolved.get("input")
        test_cases = plan.get("test_cases") or []
        plan_caps = {str(c.get("capability_id") or "") for c in test_cases}

        is_endpoint_only = bool(plan_caps & {"CVE_SAFE_CHECK", "UNAUTH_ACCESS_CHECK"}) and not (
            plan_caps & {"SQLI_DETECTION", "XSS_DETECTION", "BROWSER_INTERACTION"}
        )
        if not isinstance(endpoint, dict) or (
            not isinstance(target_input, dict) and not is_endpoint_only
        ):
            return PlanExecutionResult(
                plan_id=plan_id,
                hypothesis_ref=hypothesis_ref,
                outcome=ValidationOutcome.INCONCLUSIVE,
                stop_reason="MISSING_RESOLVED_TARGET",
            )

        param_name = (
            str(target_input.get("parameter") or "") if isinstance(target_input, dict) else ""
        )
        param_location: InputLocation | None = None
        if isinstance(target_input, dict) and target_input.get("location"):
            location_raw = str(target_input.get("location"))
            try:
                param_location = InputLocation(location_raw)
            except ValueError:
                return PlanExecutionResult(
                    plan_id=plan_id,
                    hypothesis_ref=hypothesis_ref,
                    outcome=ValidationOutcome.UNSUPPORTED,
                    stop_reason=f"UNSUPPORTED_LOCATION:{location_raw}",
                )

        loc_err = _validate_plan_location(plan_caps=plan_caps, param_location=param_location)
        if loc_err is not None:
            return PlanExecutionResult(
                plan_id=plan_id,
                hypothesis_ref=hypothesis_ref,
                outcome=(
                    ValidationOutcome.INCONCLUSIVE
                    if loc_err == "MISSING_RESOLVED_TARGET"
                    else ValidationOutcome.UNSUPPORTED
                ),
                stop_reason=loc_err,
            )

        limits = plan.get("execution_limits") or {}
        ctx = _PlanRunContext(
            plan_id=plan_id,
            hypothesis_ref=hypothesis_ref,
            target_url=str(endpoint.get("url") or ""),
            method=str(endpoint.get("method") or "GET").upper(),
            param_name=param_name,
            param_location=param_location,
            request_template_ref=resolved.get("request_template_ref"),
            auth_ref=resolved.get("auth_ref"),
            resolved_cve=dict(resolved.get("cve") or {}),
            plan_caps=plan_caps,
            aggregate_budget=int(limits.get("aggregate_max_requests") or 250),
        )

        for case in test_cases:
            tc_id = str(case["test_case_id"])
            step_ref = str(case.get("tactic_step_ref") or "")
            cap_id = str(case["capability_id"])
            deps = [str(dep) for dep in (case.get("dependencies") or [])]
            case_max_req = max(1, int(case.get("max_requests") or 1))

            if any(dep not in ctx.executed_ok for dep in deps):
                ctx.record_skip(tc_id, step_ref, cap_id, "UNSATISFIED_DEPENDENCY")
                continue

            if ctx.budget_used + case_max_req > ctx.aggregate_budget:
                ctx.stop_reason = "BUDGET_EXHAUSTED"
                ctx.record_skip(
                    tc_id,
                    step_ref,
                    cap_id,
                    "BUDGET_EXHAUSTED",
                    triggered=["BUDGET_EXHAUSTED"],
                )
                break

            handler = self._registry.get(cap_id)
            if handler is None:
                return PlanExecutionResult(
                    plan_id=ctx.plan_id,
                    hypothesis_ref=ctx.hypothesis_ref,
                    outcome=ValidationOutcome.UNSUPPORTED,
                    stop_reason=f"UNSUPPORTED_CAPABILITY:{cap_id}",
                    case_results=ctx.case_results,
                    artifact_refs=ctx.all_artifacts,
                    estimated_requests_budget_used=ctx.budget_used,
                )

            should_stop = await handler(ctx, case)
            if should_stop:
                break

        outcome = _resolve_final_outcome(ctx)
        feedback = _build_refinement_feedback(ctx, outcome)
        return PlanExecutionResult(
            plan_id=ctx.plan_id,
            hypothesis_ref=ctx.hypothesis_ref,
            outcome=outcome,
            stop_reason=ctx.stop_reason,
            dbms_identified=ctx.dbms_identified,
            tested_techniques=ctx.tested_techniques,
            confirmed_techniques=ctx.confirmed_techniques,
            matched_template_ids=ctx.matched_template_ids,
            proofs=ctx.all_proofs,
            artifact_refs=ctx.all_artifacts,
            case_results=ctx.case_results,
            estimated_requests_budget_used=ctx.budget_used,
            refinement_feedback=feedback,
        )

    async def _execute_http_request(self, ctx: _PlanRunContext, case: dict[str, Any]) -> bool:
        tc_id = str(case["test_case_id"])
        step_ref = str(case.get("tactic_step_ref") or "")
        stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
        cap_args = dict(case.get("capability_arguments") or {})

        case_max_req = max(1, int(case.get("max_requests") or 1))
        sample_count = min(3, case_max_req, max(1, int(cap_args.get("sample_count", 2))))

        http_in = HttpRequestCapabilityInput(
            request_artifact_ref=ctx.request_template_ref,
            target_url=ctx.target_url,
            method=ctx.method,  # type: ignore[arg-type]
            auth_ref=ctx.auth_ref,
            sample_count=sample_count,
            timeout_seconds=min(60, max(1, int(cap_args.get("timeout_seconds", 15)))),
        )
        http_out = await self._http_adapter.execute(http_in)
        ctx.budget_used += http_in.sample_count
        _append_unique(ctx.all_artifacts, http_out.artifact_refs)

        if http_out.error_code:
            ctx.error_codes.append(http_out.error_code)

        triggered = _evaluate_http_stops(http_out, stop_conds)
        ctx.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id="HTTP_REQUEST",
                status="EXECUTED",
                http_output=http_out,
                triggered_stop_conditions=triggered,
            )
        )
        if http_out.execution_status == CapabilityExecutionStatus.COMPLETED:
            ctx.baseline_output = http_out
            _append_unique(ctx.baseline_refs, http_out.artifact_refs)
            is_cve_only = "CVE_SAFE_CHECK" in ctx.plan_caps and not (
                ctx.plan_caps & {"SQLI_DETECTION", "XSS_DETECTION", "BROWSER_INTERACTION"}
            )
            cve_reachability_ok = (
                is_cve_only
                and "BASELINE_NOT_READY" not in stop_conds
                and http_out.reachable is True
                and not http_out.auth_failure_detected
                and not http_out.rate_limited
                and not http_out.waf_or_filter_detected
            )
            if http_out.baseline_ready or cve_reachability_ok:
                ctx.executed_ok.add(tc_id)

        if http_out.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
            ctx.stop_reason = http_out.error_code
            return True
        if triggered:
            ctx.stop_reason = triggered[0]
            return True
        if http_out.execution_status != CapabilityExecutionStatus.COMPLETED:
            ctx.stop_reason = http_out.error_code or "HTTP_REQUEST_FAILED"
            return True
        return False

    async def _execute_sqli_detection(self, ctx: _PlanRunContext, case: dict[str, Any]) -> bool:
        tc_id = str(case["test_case_id"])
        step_ref = str(case.get("tactic_step_ref") or "")
        stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
        is_optional = bool(case.get("optional", False))
        case_max_req = int(case.get("max_requests") or 1)
        cap_args = dict(case.get("capability_arguments") or {})

        if is_optional and (
            ctx.confirmed_techniques
            or ctx.baseline_output is None
            or ctx.baseline_output.target_stable is not True
        ):
            ctx.record_skip(tc_id, step_ref, "SQLI_DETECTION", "OPTIONAL_PRECONDITION_NOT_MET")
            return False

        if not ctx.baseline_refs:
            ctx.stop_reason = "BASELINE_NOT_READY"
            ctx.record_skip(
                tc_id,
                step_ref,
                "SQLI_DETECTION",
                "BASELINE_NOT_READY",
                triggered=["BASELINE_NOT_READY"],
            )
            return True

        raw_techniques = cap_args.get("techniques") or (
            [case["technique"]] if case.get("technique") else ["ERROR", "BOOLEAN", "UNION"]
        )
        if ctx.param_location is None:
            ctx.stop_reason = "MISSING_RESOLVED_TARGET"
            ctx.record_skip(tc_id, step_ref, "SQLI_DETECTION", "MISSING_RESOLVED_TARGET")
            return True
        clamped_case_max = max(1, case_max_req)
        if clamped_case_max < 10:
            ctx.stop_reason = "BUDGET_EXHAUSTED"
            ctx.record_skip(
                tc_id,
                step_ref,
                "SQLI_DETECTION",
                "BUDGET_EXHAUSTED",
                triggered=["BUDGET_EXHAUSTED"],
            )
            return True
        clamped_sqli_max = min(
            500,
            clamped_case_max,
            max(10, int(cap_args.get("max_requests", clamped_case_max))),
        )
        sqli_in = SqliDetectionCapabilityInput(
            request_artifact_ref=ctx.request_template_ref,
            target_url=ctx.target_url,
            method=ctx.method,  # type: ignore[arg-type]
            parameter_name=ctx.param_name,
            parameter_location=ctx.param_location,
            auth_ref=ctx.auth_ref,
            baseline_artifact_refs=list(ctx.baseline_refs),
            techniques=[SQLiTechnique(t) for t in raw_techniques],
            dbms_hint=cap_args.get("dbms_hint"),
            injection_prefix=cap_args.get("injection_prefix"),
            injection_suffix=cap_args.get("injection_suffix"),
            union_columns=cap_args.get("union_columns"),
            max_requests=clamped_sqli_max,
            timeout_seconds=min(300, max(5, int(cap_args.get("timeout_seconds", 120)))),
            risk_profile=RiskProfile(str(cap_args.get("risk_profile") or "LOW")),
        )
        sqli_out = await self._sqli_adapter.execute(sqli_in, baseline=ctx.baseline_output)
        pass_count = max(1, int(getattr(self._sqli_adapter, "last_pass_count", 1) or 1))
        ctx.budget_used += sqli_in.max_requests * pass_count
        _append_unique(ctx.all_artifacts, sqli_out.artifact_refs)
        _append_unique(ctx.tested_techniques, sqli_out.tested_techniques)
        _append_unique(ctx.confirmed_techniques, sqli_out.confirmed_techniques)
        ctx.all_proofs.extend(sqli_out.proofs)
        if sqli_out.dbms_identified and not ctx.dbms_identified:
            ctx.dbms_identified = sqli_out.dbms_identified
        if sqli_out.heuristic_signal_detected:
            ctx.heuristic_seen = True
        if sqli_out.error_code:
            ctx.error_codes.append(sqli_out.error_code)

        triggered = _evaluate_sqli_stops(sqli_out, stop_conds)
        ctx.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id="SQLI_DETECTION",
                status="EXECUTED",
                sqli_output=sqli_out,
                triggered_stop_conditions=triggered,
            )
        )
        if sqli_out.execution_status == CapabilityExecutionStatus.COMPLETED:
            ctx.executed_ok.add(tc_id)
            ctx.capabilities_executed += 1
        if sqli_out.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
            ctx.stop_reason = sqli_out.error_code
            return True
        if triggered:
            ctx.stop_reason = triggered[0]
            return True
        if sqli_out.execution_status != CapabilityExecutionStatus.COMPLETED:
            ctx.stop_reason = sqli_out.error_code or "SQLI_DETECTION_FAILED"
            return True
        return False

    async def _execute_xss_detection(self, ctx: _PlanRunContext, case: dict[str, Any]) -> bool:
        tc_id = str(case["test_case_id"])
        step_ref = str(case.get("tactic_step_ref") or "")
        stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
        is_optional = bool(case.get("optional", False))
        case_max_req = int(case.get("max_requests") or 1)
        cap_args = dict(case.get("capability_arguments") or {})

        already_verified_xss = any(isinstance(p, XSSProof) and p.verified for p in ctx.all_proofs)
        if is_optional and (
            ctx.param_location == InputLocation.DOM
            or already_verified_xss
            or ctx.baseline_output is None
            or ctx.baseline_output.target_stable is not True
        ):
            ctx.record_skip(tc_id, step_ref, "XSS_DETECTION", "OPTIONAL_PRECONDITION_NOT_MET")
            return False

        if not ctx.baseline_refs:
            ctx.stop_reason = "BASELINE_NOT_READY"
            ctx.record_skip(
                tc_id,
                step_ref,
                "XSS_DETECTION",
                "BASELINE_NOT_READY",
                triggered=["BASELINE_NOT_READY"],
            )
            return True

        if ctx.param_location is None:
            ctx.stop_reason = "MISSING_RESOLVED_TARGET"
            ctx.record_skip(tc_id, step_ref, "XSS_DETECTION", "MISSING_RESOLVED_TARGET")
            return True
        clamped_case_max = max(1, case_max_req)
        if clamped_case_max < 10:
            ctx.stop_reason = "BUDGET_EXHAUSTED"
            ctx.record_skip(
                tc_id,
                step_ref,
                "XSS_DETECTION",
                "BUDGET_EXHAUSTED",
                triggered=["BUDGET_EXHAUSTED"],
            )
            return True
        clamped_xss_max = min(
            500,
            clamped_case_max,
            max(10, int(cap_args.get("max_requests", clamped_case_max))),
        )
        xss_in = XssDetectionCapabilityInput(
            request_artifact_ref=ctx.request_template_ref,
            target_url=ctx.target_url,
            method=ctx.method,  # type: ignore[arg-type]
            parameter_name=ctx.param_name,
            parameter_location=ctx.param_location,
            auth_ref=ctx.auth_ref,
            baseline_artifact_refs=list(ctx.baseline_refs),
            max_requests=clamped_xss_max,
            timeout_seconds=min(300, max(5, int(cap_args.get("timeout_seconds", 120)))),
            risk_profile=RiskProfile(str(cap_args.get("risk_profile") or "LOW")),
        )
        xss_out = await self._xss_adapter.execute(xss_in, baseline=ctx.baseline_output)
        ctx.budget_used += xss_in.max_requests
        _append_unique(ctx.all_artifacts, xss_out.artifact_refs)
        ctx.all_proofs.extend(xss_out.proofs)
        ctx.xss_tested = True
        ctx.xss_needs_browser = xss_out.needs_browser_verification
        ctx.xss_last_status = xss_out.detection_status
        if xss_out.detection_status == DetectionStatus.HEURISTIC_ONLY:
            ctx.xss_heuristic_unresolved = True
        if xss_out.error_code:
            ctx.error_codes.append(xss_out.error_code)

        triggered = _evaluate_xss_stops(xss_out, stop_conds)
        ctx.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id="XSS_DETECTION",
                status="EXECUTED",
                xss_output=xss_out,
                triggered_stop_conditions=triggered,
            )
        )
        if xss_out.execution_status == CapabilityExecutionStatus.COMPLETED:
            ctx.executed_ok.add(tc_id)
            ctx.capabilities_executed += 1
        if xss_out.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
            ctx.stop_reason = xss_out.error_code
            return True
        if triggered:
            ctx.stop_reason = triggered[0]
            return True
        if xss_out.execution_status != CapabilityExecutionStatus.COMPLETED:
            ctx.stop_reason = xss_out.error_code or "XSS_DETECTION_FAILED"
            return True
        return False

    async def _execute_browser_interaction(
        self, ctx: _PlanRunContext, case: dict[str, Any]
    ) -> bool:
        tc_id = str(case["test_case_id"])
        step_ref = str(case.get("tactic_step_ref") or "")
        stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
        is_optional = bool(case.get("optional", False))
        cap_args = dict(case.get("capability_arguments") or {})

        already_verified_xss = any(isinstance(p, XSSProof) and p.verified for p in ctx.all_proofs)
        xss_clean_no_browser = (
            ctx.xss_tested
            and not ctx.xss_needs_browser
            and (already_verified_xss or ctx.xss_last_status == DetectionStatus.NOT_DETECTED)
        )
        if is_optional and (
            already_verified_xss
            or xss_clean_no_browser
            or ctx.baseline_output is None
            or ctx.baseline_output.target_stable is not True
        ):
            ctx.record_skip(
                tc_id, step_ref, "BROWSER_INTERACTION", "OPTIONAL_PRECONDITION_NOT_MET"
            )
            return False

        if ctx.method not in {"GET", "POST"}:
            ctx.error_codes.append("E_UNSUPPORTED_INPUT")
            ctx.stop_reason = "E_UNSUPPORTED_INPUT"
            ctx.record_skip(tc_id, step_ref, "BROWSER_INTERACTION", "E_UNSUPPORTED_INPUT")
            return True

        if ctx.param_location is None:
            ctx.stop_reason = "MISSING_RESOLVED_TARGET"
            ctx.record_skip(tc_id, step_ref, "BROWSER_INTERACTION", "MISSING_RESOLVED_TARGET")
            return True
        canary_token = str(cap_args.get("canary_token") or f"wsc-{secrets.token_hex(8)}")
        candidate_payload_ref = cap_args.get(
            "candidate_payload_ref"
        ) or latest_candidate_payload_ref_from_materializer(
            self._materializer, ctx.target_url, ctx.param_name
        )
        browser_in = BrowserInteractionCapabilityInput(
            target_url=ctx.target_url,
            method=ctx.method,  # type: ignore[arg-type]
            parameter_name=ctx.param_name,
            parameter_location=ctx.param_location,
            auth_ref=ctx.auth_ref,
            canary_token=canary_token,
            candidate_payload_ref=candidate_payload_ref,
            timeout_seconds=min(120, max(5, int(cap_args.get("timeout_seconds", 30)))),
        )
        browser_out = await self._browser_adapter.execute(browser_in, baseline=ctx.baseline_output)
        ctx.budget_used += 1
        _append_unique(ctx.all_artifacts, browser_out.artifact_refs)
        ctx.all_proofs.extend(browser_out.proofs)
        if browser_out.error_code:
            ctx.error_codes.append(browser_out.error_code)

        triggered = _evaluate_browser_stops(browser_out, stop_conds)
        ctx.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id="BROWSER_INTERACTION",
                status="EXECUTED",
                browser_output=browser_out,
                triggered_stop_conditions=triggered,
            )
        )
        if browser_out.execution_status == CapabilityExecutionStatus.COMPLETED:
            ctx.executed_ok.add(tc_id)
            ctx.capabilities_executed += 1
            ctx.xss_heuristic_unresolved = False
        if browser_out.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
            ctx.stop_reason = browser_out.error_code
            return True
        if triggered:
            ctx.stop_reason = triggered[0]
            return True
        if browser_out.execution_status != CapabilityExecutionStatus.COMPLETED:
            ctx.stop_reason = browser_out.error_code or "BROWSER_INTERACTION_FAILED"
            return True
        return False

    async def _execute_cve_safe_check(self, ctx: _PlanRunContext, case: dict[str, Any]) -> bool:
        tc_id = str(case["test_case_id"])
        step_ref = str(case.get("tactic_step_ref") or "")
        stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
        case_max_req = int(case.get("max_requests") or 50)
        cap_args = dict(case.get("capability_arguments") or {})

        raw_refs = cap_args.get("template_allowlist_refs") or ctx.resolved_cve.get(
            "template_allowlist_refs"
        )
        if not isinstance(raw_refs, list) or not raw_refs:
            ctx.error_codes.append("E_UNSUPPORTED_INPUT")
            ctx.stop_reason = "NO_APPROVED_TEMPLATE"
            ctx.record_skip(tc_id, step_ref, "CVE_SAFE_CHECK", "NO_APPROVED_TEMPLATE")
            return True

        case_max_req = max(1, int(case.get("max_requests") or 50))
        clamped_cve_max = min(
            200,
            case_max_req,
            max(1, int(cap_args.get("max_requests", case_max_req))),
        )
        cve_in = CveSafeCheckCapabilityInput(
            target_url=ctx.target_url,
            cve_id=cap_args.get("cve_id") or ctx.resolved_cve.get("cve_id"),
            technology_name=cap_args.get("technology_name")
            or ctx.resolved_cve.get("technology_name"),
            technology_version=cap_args.get("technology_version")
            or ctx.resolved_cve.get("technology_version"),
            template_allowlist_refs=[str(ref) for ref in raw_refs],
            auth_ref=ctx.auth_ref,
            max_requests=clamped_cve_max,
            timeout_seconds=min(300, max(5, int(cap_args.get("timeout_seconds", 60)))),
            risk_profile=RiskProfile(str(cap_args.get("risk_profile") or "LOW")),
        )
        cve_out = await self._cve_adapter.execute(cve_in, baseline=ctx.baseline_output)
        ctx.budget_used += cve_in.max_requests
        _append_unique(ctx.all_artifacts, cve_out.artifact_refs)
        _append_unique(ctx.matched_template_ids, cve_out.matched_template_ids)
        ctx.all_proofs.extend(cve_out.proofs)
        if cve_out.error_code:
            ctx.error_codes.append(cve_out.error_code)

        triggered = _evaluate_cve_stops(cve_out, stop_conds)
        ctx.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id="CVE_SAFE_CHECK",
                status="EXECUTED",
                cve_output=cve_out,
                triggered_stop_conditions=triggered,
            )
        )
        if cve_out.execution_status == CapabilityExecutionStatus.COMPLETED:
            ctx.executed_ok.add(tc_id)
            ctx.capabilities_executed += 1
        if cve_out.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
            ctx.stop_reason = cve_out.error_code
            return True
        if triggered:
            ctx.stop_reason = triggered[0]
            return True
        if cve_out.execution_status != CapabilityExecutionStatus.COMPLETED:
            ctx.stop_reason = cve_out.error_code or "CVE_SAFE_CHECK_FAILED"
            return True
        return False

    async def _execute_safe_http_verify(self, ctx: _PlanRunContext, case: dict[str, Any]) -> bool:
        tc_id = str(case["test_case_id"])
        step_ref = str(case.get("tactic_step_ref") or "")
        stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
        case_max_req = int(case.get("max_requests") or 6)
        cap_args = dict(case.get("capability_arguments") or {})

        clamped_safe_max_req = max(1, case_max_req)
        clamped_safe_max = min(
            10,
            clamped_safe_max_req,
            max(1, int(cap_args.get("max_requests", clamped_safe_max_req))),
        )
        safe_in = SafeHttpVerifyCapabilityInput(
            target_url=ctx.target_url,
            method="POST" if ctx.method == "POST" else "GET",
            parameter_name=ctx.param_name,
            parameter_location=ctx.param_location or InputLocation.QUERY,
            verify_mode=SafeHttpVerifyMode(str(cap_args["verify_mode"])),
            payload_candidates=[str(p) for p in (cap_args.get("payload_candidates") or [])],
            expected_marker=cap_args.get("expected_marker"),
            auth_ref=ctx.auth_ref,
            max_requests=clamped_safe_max,
            timeout_seconds=min(60, max(1, int(cap_args.get("timeout_seconds", 15)))),
            risk_profile=RiskProfile(str(cap_args.get("risk_profile") or "LOW")),
        )
        safe_out: SafeHttpVerifyCapabilityOutput = await self._safe_http_adapter.execute(safe_in)
        ctx.budget_used += safe_out.requests_sent or safe_in.max_requests
        _append_unique(ctx.all_artifacts, safe_out.artifact_refs)
        ctx.all_proofs.extend(safe_out.proofs)
        if safe_out.error_code:
            ctx.error_codes.append(safe_out.error_code)

        triggered: list[str] = []
        if "VERIFIED_PROOF_FOUND" in stop_conds and any(p.verified for p in safe_out.proofs):
            triggered.append("VERIFIED_PROOF_FOUND")
        if safe_out.error_code == "E_RATE_LIMITED" and "RATE_LIMITED" in stop_conds:
            triggered.append("RATE_LIMITED")
        if safe_out.error_code == "E_AUTH_EXPIRED" and "AUTH_FAILURE" in stop_conds:
            triggered.append("AUTH_FAILURE")

        ctx.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id="SAFE_HTTP_VERIFY",
                status="EXECUTED",
                safe_http_output=safe_out,
                triggered_stop_conditions=triggered,
            )
        )
        if safe_out.execution_status == CapabilityExecutionStatus.COMPLETED:
            ctx.executed_ok.add(tc_id)
            ctx.capabilities_executed += 1
        if safe_out.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
            ctx.stop_reason = safe_out.error_code
            return True
        if triggered:
            ctx.stop_reason = triggered[0]
            return True
        if safe_out.execution_status != CapabilityExecutionStatus.COMPLETED:
            ctx.stop_reason = safe_out.error_code or "SAFE_HTTP_VERIFY_FAILED"
            return True
        return False

    async def _execute_unauth_access_check(
        self, ctx: _PlanRunContext, case: dict[str, Any]
    ) -> bool:
        tc_id = str(case["test_case_id"])
        step_ref = str(case.get("tactic_step_ref") or "")
        stop_conds = [str(cond) for cond in (case.get("stop_conditions") or [])]
        case_max_req = int(case.get("max_requests") or 4)
        cap_args = dict(case.get("capability_arguments") or {})

        raw_modes = cap_args.get("check_modes") or [
            UnauthAccessMode.NO_AUTH_HEADER.value,
            UnauthAccessMode.INVALID_BEARER_TOKEN.value,
        ]
        modes = [UnauthAccessMode(str(m)) for m in raw_modes]
        clamped_unauth_max_req = max(1, case_max_req)
        clamped_unauth_max = min(
            4,
            clamped_unauth_max_req,
            max(1, int(cap_args.get("max_requests", clamped_unauth_max_req))),
        )
        unauth_in = UnauthAccessCapabilityInput(
            target_url=ctx.target_url,
            method=ctx.method,
            auth_ref=ctx.auth_ref,
            check_modes=modes,
            compare_with_authenticated_baseline=bool(
                cap_args.get("compare_with_authenticated_baseline", True)
            ),
            max_requests=clamped_unauth_max,
            timeout_seconds=min(60, max(1, int(cap_args.get("timeout_seconds", 15)))),
            risk_profile=RiskProfile(str(cap_args.get("risk_profile") or "LOW")),
        )
        unauth_out: UnauthAccessCapabilityOutput = await self._unauth_access_adapter.execute(
            unauth_in
        )
        ctx.budget_used += unauth_out.requests_sent or unauth_in.max_requests
        _append_unique(ctx.all_artifacts, unauth_out.artifact_refs)
        ctx.all_proofs.extend(unauth_out.proofs)
        if unauth_out.error_code:
            ctx.error_codes.append(unauth_out.error_code)

        triggered: list[str] = []
        if "VERIFIED_PROOF_FOUND" in stop_conds and any(p.verified for p in unauth_out.proofs):
            triggered.append("VERIFIED_PROOF_FOUND")
        if unauth_out.error_code == "E_RATE_LIMITED" and "RATE_LIMITED" in stop_conds:
            triggered.append("RATE_LIMITED")

        ctx.case_results.append(
            TestCaseExecutionRecord(
                test_case_id=tc_id,
                tactic_step_ref=step_ref,
                capability_id="UNAUTH_ACCESS_CHECK",
                status="EXECUTED",
                unauth_access_output=unauth_out,
                triggered_stop_conditions=triggered,
            )
        )
        if unauth_out.execution_status == CapabilityExecutionStatus.COMPLETED:
            ctx.executed_ok.add(tc_id)
            ctx.capabilities_executed += 1
        if unauth_out.error_code in {"E_SCOPE", "E_POLICY_BLOCKED"}:
            ctx.stop_reason = unauth_out.error_code
            return True
        if triggered:
            ctx.stop_reason = triggered[0]
            return True
        if unauth_out.execution_status != CapabilityExecutionStatus.COMPLETED:
            ctx.stop_reason = unauth_out.error_code or "UNAUTH_ACCESS_CHECK_FAILED"
            return True
        return False
