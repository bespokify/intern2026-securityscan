"""Module 3 BROWSER_INTERACTION adapter wrapping deterministic Playwright XSS verification."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import playwright_xss as l6_playwright_xss
from websecuritycheck.domain.models import ExecutionPolicy

from ._policy import check_scope_and_policy
from .models import (
    SUPPORTED_BROWSER_XSS_LOCATIONS,
    BrowserInteractionCapabilityInput,
    BrowserInteractionCapabilityOutput,
    CapabilityExecutionStatus,
    HttpRequestCapabilityOutput,
    XSSProof,
)
from .resolvers import (
    InMemoryRequestMaterializer,
    RequestMaterializerProtocol,
    resolve_candidate_payload_from_materializer,
)
from .verifier import verify_browser_xss_proofs

L6VerifyXssBrowserFn = Callable[..., Awaitable[dict[str, Any]]]


class PlaywrightXssAdapter:
    """SDK adapter executing ``BROWSER_INTERACTION`` via ``playwright_xss.verify_xss_browser``."""

    def __init__(
        self,
        *,
        authorized_scope: Sequence[str] | None = None,
        policy: ExecutionPolicy | None = None,
        materializer: RequestMaterializerProtocol | None = None,
        verify_fn: L6VerifyXssBrowserFn | None = None,
    ) -> None:
        self._scope = list(authorized_scope) if authorized_scope is not None else None
        self._policy = policy
        self._materializer = materializer or InMemoryRequestMaterializer()
        self._verify_fn = verify_fn or l6_playwright_xss.verify_xss_browser

    @property
    def materializer(self) -> RequestMaterializerProtocol:
        return self._materializer

    def _check_preconditions(self, request: BrowserInteractionCapabilityInput) -> str | None:
        policy_err = check_scope_and_policy(
            request.target_url,
            method=request.method,
            authorized_scope=self._scope,
            policy=self._policy,
            tool_ids=("playwright_xss", "verify_xss_browser", "browser"),
        )
        if policy_err is not None:
            return policy_err
        if request.parameter_location not in SUPPORTED_BROWSER_XSS_LOCATIONS:
            return "E_UNSUPPORTED_INPUT"
        return None

    async def execute(
        self,
        request: BrowserInteractionCapabilityInput,
        *,
        baseline: HttpRequestCapabilityOutput | None = None,
    ) -> BrowserInteractionCapabilityOutput:
        """Execute deterministic Playwright XSS verification and verify canary proof."""

        pre_err = self._check_preconditions(request)
        if pre_err is not None:
            return BrowserInteractionCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                error_code=pre_err,
            )

        materialized = self._materializer.resolve_request(auth_ref=request.auth_ref)
        candidate_payload = resolve_candidate_payload_from_materializer(
            self._materializer, request.candidate_payload_ref
        )

        effective_timeout = float(request.timeout_seconds)
        if self._policy is not None:
            effective_timeout = min(effective_timeout, float(self._policy.max_execution_seconds))

        try:
            envelope_res = await self._verify_fn(
                request.target_url,
                request.parameter_name,
                parameter_location=request.parameter_location.value,
                method=request.method,
                canary_token=request.canary_token,
                candidate_payload=candidate_payload,
                timeout_seconds=effective_timeout,
                headers=materialized.headers or None,
                cookies=materialized.cookies or None,
                body=materialized.body,
            )
        except ToolError as exc:
            exec_status = (
                CapabilityExecutionStatus.TIMEOUT
                if exc.code == "E_TIMEOUT"
                else CapabilityExecutionStatus.FAILED
            )
            return BrowserInteractionCapabilityOutput(
                execution_status=exec_status,
                error_code=exc.code,
            )

        data = envelope_res.get("data") or {}
        artifact_refs: list[str] = []
        for manifest in data.get("artifact_manifests") or []:
            ref = self._materializer.record_artifact(manifest)
            if ref not in artifact_refs:
                artifact_refs.append(ref)

        js_confirmed = bool(data.get("js_execution_confirmed", False))
        matched_canary = bool(data.get("matched_canary_token", False))
        execution_sink = data.get("execution_sink")
        csp_blocked = data.get("csp_blocked")

        candidate_proofs: list[XSSProof] = []
        if js_confirmed or matched_canary:
            candidate_proofs.append(
                XSSProof(
                    parameter_name=request.parameter_name,
                    verification_method="playwright_canary_callback",
                    execution_sink=str(execution_sink) if execution_sink else None,
                    matched_canary_token=matched_canary,
                    evidence_refs=list(artifact_refs),
                    redacted_payload_summary=(
                        f"Playwright canary execution observed in sink={execution_sink}"
                        if execution_sink
                        else "Playwright canary execution observed"
                    ),
                    verified=False,
                )
            )

        raw_output = BrowserInteractionCapabilityOutput(
            execution_status=CapabilityExecutionStatus.COMPLETED,
            js_execution_confirmed=js_confirmed,
            matched_canary_token=matched_canary,
            execution_sink=str(execution_sink) if execution_sink else None,
            csp_blocked=csp_blocked if isinstance(csp_blocked, bool) else None,
            proofs=candidate_proofs,
            artifact_refs=artifact_refs,
            error_code=None,
        )
        return verify_browser_xss_proofs(
            raw_output,
            baseline=baseline,
            candidate_proofs=candidate_proofs,
        )
