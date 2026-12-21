"""Deterministic Module 1 -> Module 2 driver.

Productionizes the orchestration the live whitebox harness proved: run the
recon tools, canonicalize each result into one `TargetModel`, then run the
Module 2 analysis pipeline and return the `Module2CorrelationEnvelope` the AI
hypothesis agent consumes.

There is no model and no agent here. Module 1 and Module 2 are deterministic,
so the driver calls their public functions in the order Module 2's handoff
documents rather than letting an LLM decide. The core (`collect_m1`,
`run_module2`, `run_pipeline`) has no dependency on the Layer 6 tool package:
the caller supplies each recon tool as an awaitable via `ReconStep`.
`build_default_recon_steps` is the one place that reaches for the bundled
tools, and it does so with a lazy import so importing this module stays cheap.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from .analysis.correlation import (
    CorrelationTrustPolicy,
    Module2CorrelationEnvelope,
    build_correlation_envelope,
    correlate_evidence,
)
from .analysis.cve import (
    AsyncVulnerabilityKnowledgePort,
    VulnerabilityKnowledgeProvider,
    aextract_cve_candidates,
    extract_cve_candidates,
    seed_manifest_technologies,
)
from .analysis.inputs import extract_input_candidates
from .analysis.opengrep_adapter import AsyncSourceAnalysisPort
from .analysis.route_binding import extract_route_bindings, seed_source_routes
from .analysis.sinks import aextract_sink_candidates
from .domain import (
    ArtifactManifest,
    AssessmentConfig,
    ToolExecutionResult,
    ToolExecutionStatus,
)
from .domain.analysis_models import (
    Module2AnalysisRequest,
    Module2Output,
    validate_module2_handoff,
)
from .recon import process_tool_result
from .recon.evidence import RecordIdAllocator

# Spec paths the default recon tries, in order, for an API target. Each is
# optional: a 404 is skipped, not fatal. Kept identical to the live harness.
OPENAPI_PATHS = ("/openapi.json", "/openapi.yaml", "/swagger.json", "/v3/api-docs")


class ReconProfile(StrEnum):
    """Composable multi-source Module 1 recon profiles."""

    STANDARD = "standard"
    SPA = "spa"
    API = "api"
    FULL = "full"


def _validate_http_token(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned or any(
        ch.isspace() or ch in {":", ";", "="} or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned
    ):
        raise ValueError(f"invalid {label}")
    return cleaned


def _validate_http_value(value: str, label: str) -> str:
    if any(ch in {"\r", "\n", "\x00"} for ch in value):
        raise ValueError(f"invalid {label}")
    return value


@dataclass(frozen=True)
class ReconAuthConfig:
    """In-memory auth headers/cookies for authenticated M1 recon.

    Values are validated against header injection (CR/LF/NUL) and forwarded
    ONLY to in-memory HTTP/Playwright clients (never to CLI subprocess argv).
    """

    headers: Mapping[str, str] = field(default_factory=dict)
    cookies: Mapping[str, str] = field(default_factory=dict)
    storage_state_path: str | None = None

    def __post_init__(self) -> None:
        validated_headers: dict[str, str] = {}
        for k, v in self.headers.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError("auth headers must be string key-value pairs")
            name = k.strip()
            if not name or any(
                ch.isspace() or ch == ":" or ord(ch) < 32 or ord(ch) == 127 for ch in name
            ):
                raise ValueError("invalid auth header name")
            _validate_http_value(v, "auth header value")
            validated_headers[name] = v

        validated_cookies: dict[str, str] = {}
        for k, v in self.cookies.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError("auth cookies must be string key-value pairs")
            cname = _validate_http_token(k, "auth cookie name")
            if ";" in v:
                raise ValueError("invalid auth cookie value")
            _validate_http_value(v, "auth cookie value")
            validated_cookies[cname] = v

        object.__setattr__(self, "headers", validated_headers)
        object.__setattr__(self, "cookies", validated_cookies)

    def to_http_headers(self) -> dict[str, str]:
        """Materialize combined HTTP headers including serialized Cookie header."""
        merged = dict(self.headers)
        if self.cookies:
            cookie_pairs = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            existing_key = next((k for k in merged if k.casefold() == "cookie"), None)
            if existing_key is not None and merged[existing_key].strip():
                merged[existing_key] = f"{merged[existing_key].rstrip('; ')}; {cookie_pairs}"
            else:
                merged[existing_key or "Cookie"] = cookie_pairs
        return merged


@dataclass(frozen=True)
class ReconStepDiagnostic:
    """Structured execution outcome for one recon step."""

    tool_id: str
    target: str
    status: Literal["completed", "skipped_optional"]
    reason: str | None = None


@dataclass(frozen=True)
class M1CollectionResult:
    """Canonical Module 1 request plus step-level recon diagnostics."""

    request: Module2AnalysisRequest
    step_diagnostics: tuple[ReconStepDiagnostic, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReconStep:
    """One recon tool call the driver canonicalizes into the TargetModel.

    `call` is an awaitable returning the tool's Layer 6 envelope (a dict).
    A step that may legitimately find nothing - an OpenAPI spec that does not
    exist - sets `optional=True`: any error from `call` then skips the step
    instead of aborting the whole collection.
    """

    tool_id: str
    result_type: str
    target: str
    call: Callable[[], Awaitable[dict[str, Any]]]
    optional: bool = False


def _extract_manifests(envelope: Mapping[str, Any]) -> list[ArtifactManifest]:
    data = envelope.get("data")
    raw = data.get("artifact_manifests") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        return []
    return [ArtifactManifest.model_validate(item) for item in raw if isinstance(item, dict)]


async def collect_m1_with_diagnostics(
    assessment: AssessmentConfig,
    steps: Sequence[ReconStep],
    *,
    target_id: str = "TGT-001",
    source_repo_path: str | None = None,
    allocator: RecordIdAllocator | None = None,
    include_source_routes: bool = False,
) -> M1CollectionResult:
    """Run recon `steps`, folding results into one `Module2AnalysisRequest` with diagnostics."""
    allocator = allocator or RecordIdAllocator()
    target_model = None
    observations: list[Any] = []
    evidence: list[Any] = []
    diagnostics: list[ReconStepDiagnostic] = []
    warnings: list[str] = []
    seen_warnings: set[str] = set()
    exec_seq = 1

    for step in steps:
        try:
            envelope = await step.call()
        except Exception as exc:
            if step.optional:
                reason = f"{type(exc).__name__}"
                diagnostics.append(
                    ReconStepDiagnostic(
                        tool_id=step.tool_id,
                        target=step.target,
                        status="skipped_optional",
                        reason=reason,
                    )
                )
                warn = f"SKIPPED_OPTIONAL_RECON:{step.tool_id}:{reason}"
                if warn not in seen_warnings:
                    seen_warnings.add(warn)
                    warnings.append(warn)
                continue
            raise

        now = datetime.now(UTC)
        execution = ToolExecutionResult(
            execution_id=f"EXEC-{exec_seq:03d}",
            assessment_id=assessment.assessment_id,
            tool_id=step.tool_id,
            target=step.target,
            result_type=step.result_type,
            result_data=envelope,
            artifact_manifests=_extract_manifests(envelope),
            status=ToolExecutionStatus.COMPLETED,
            started_at=now,
            finished_at=now,
            truncated=bool(envelope.get("truncated")),
        )
        exec_seq += 1

        processed = process_tool_result(
            execution,
            current_target_model=target_model,
            assessment=assessment,
            target_id=target_id,
            allocator=allocator,
        )
        target_model = processed.updated_target_model
        observations.extend(processed.observation_records)
        evidence.extend(processed.evidence_records)
        diagnostics.append(
            ReconStepDiagnostic(
                tool_id=step.tool_id,
                target=step.target,
                status="completed",
            )
        )
        for item in processed.warnings:
            if item not in seen_warnings:
                seen_warnings.add(item)
                warnings.append(item)

    if target_model is None:
        raise RuntimeError("no recon step produced a target model")

    request = Module2AnalysisRequest(
        target_model=target_model,
        observations=observations,
        evidence_records=evidence,
        source_repo_path=source_repo_path,
    )
    if include_source_routes:
        seed_res = seed_source_routes(request, evidence_allocator=allocator)
        request = seed_res.seeded_request
        for item in seed_res.warnings:
            if item not in seen_warnings:
                seen_warnings.add(item)
                warnings.append(item)
    return M1CollectionResult(
        request=request,
        step_diagnostics=tuple(diagnostics),
        warnings=tuple(warnings),
    )


async def collect_m1(
    assessment: AssessmentConfig,
    steps: Sequence[ReconStep],
    *,
    target_id: str = "TGT-001",
    source_repo_path: str | None = None,
    allocator: RecordIdAllocator | None = None,
    include_source_routes: bool = False,
) -> Module2AnalysisRequest:
    """Run recon `steps` and fold each result into one `Module2AnalysisRequest`.

    Each step's envelope is wrapped in a `ToolExecutionResult` and handed to
    `process_tool_result`, which canonicalizes it into the single growing
    `TargetModel` plus its observation and evidence records - the three things
    Module 2 consumes. The shared `RecordIdAllocator` keeps IDs unique across
    steps so one site stays one model.

    A non-optional step whose tool raises aborts the collection (the exception
    propagates); an optional step that raises is skipped. Raises if no step
    produced a model.
    """
    collected = await collect_m1_with_diagnostics(
        assessment,
        steps,
        target_id=target_id,
        source_repo_path=source_repo_path,
        allocator=allocator,
        include_source_routes=include_source_routes,
    )
    return collected.request


async def run_module2(
    request: Module2AnalysisRequest,
    *,
    trust_policy: CorrelationTrustPolicy,
    analyzer: AsyncSourceAnalysisPort | None = None,
    opengrep_payload: Mapping[str, Any] | None = None,
    include_source_routes: bool = False,
    cve_provider: VulnerabilityKnowledgeProvider | AsyncVulnerabilityKnowledgePort | None = None,
    include_dependency_manifests: bool = False,
    include_bounded_manifest_ranges: bool = False,
) -> Module2CorrelationEnvelope:
    """Run the Module 2 analysis pipeline over `request` and seal the envelope.

    The order follows Module 2's handoff section 11: extract inputs, CVEs and
    sinks, bind routes, correlate, then build the envelope. Sink extraction
    reads source either from a live `analyzer` (Opengrep) or from a pre-captured
    `opengrep_payload` - the latter is what makes this testable offline.

    When `include_source_routes=True` (opt-in, default `False`), uncrawled routes
    from authorized source code are seeded into `TargetModel.endpoints` with
    `DiscoverySource.SOURCE_CODE` before input/route extraction and capped at
    `<= MEDIUM` confidence (`SOURCE_CODE_SEEDED_CAP`) during correlation.

    When `include_dependency_manifests=True` (opt-in, default `False`), exact-version
    dependencies from authorized repo manifests are grounded into
    `TargetModel.technologies` before CVE extraction.

    `validate_module2_handoff` runs before the envelope is built: every ID the
    output references is checked back against the request, failing closed.
    """
    effective_request = request
    seed_limitations: list[str] = []
    seed_warnings: list[str] = []
    if include_source_routes:
        seed_res = seed_source_routes(effective_request)
        effective_request = seed_res.seeded_request
        seed_limitations.extend(seed_res.limitations)
        seed_warnings.extend(seed_res.warnings)

    if include_dependency_manifests:
        manifest_res = seed_manifest_technologies(
            effective_request,
            include_bounded_ranges=include_bounded_manifest_ranges,
        )
        effective_request = manifest_res.seeded_request
        seed_limitations.extend(manifest_res.limitations)
        seed_warnings.extend(manifest_res.warnings)

    input_result = extract_input_candidates(effective_request)
    if cve_provider is not None and hasattr(cve_provider, "aquery_by_product"):
        cve_result = await aextract_cve_candidates(
            effective_request,
            provider=cve_provider,  # type: ignore[arg-type]
        )
    else:
        cve_result = extract_cve_candidates(
            effective_request,
            provider=cve_provider,  # type: ignore[arg-type]
        )
    sink_result = await aextract_sink_candidates(
        effective_request,
        analyzer=analyzer,
        opengrep_payload=opengrep_payload,
        existing_evidence_ids={item.evidence_id for item in effective_request.evidence_records},
    )
    route_result = extract_route_bindings(
        effective_request,
        existing_evidence_ids={
            item.evidence_id
            for item in [
                *effective_request.evidence_records,
                *sink_result.analysis_evidence_records,
            ]
        },
    )
    # Route-binding evidence is itself analysis evidence; correlation must see
    # it among the request's records to ground an ENDPOINT_SINK relation.
    request_with_routes = effective_request.model_copy(
        update={
            "evidence_records": [
                *effective_request.evidence_records,
                *route_result.analysis_evidence_records,
            ]
        }
    )

    correlation = correlate_evidence(
        request_with_routes,
        input_result=input_result,
        sink_result=sink_result,
        cve_result=cve_result,
        route_binding_artifacts=route_result.route_binding_artifacts,
        trust_policy=trust_policy,
    )

    limitations = sorted(
        {
            *seed_limitations,
            *input_result.limitations,
            *sink_result.limitations,
            *cve_result.limitations,
            *route_result.limitations,
            *correlation.limitations,
        }
    )
    warnings = sorted(
        {
            *seed_warnings,
            *input_result.warnings,
            *sink_result.warnings,
            *getattr(cve_result, "warnings", ()),
            *route_result.warnings,
            *correlation.warnings,
        }
    )

    output = Module2Output(
        assessment_id=effective_request.target_model.assessment_id,
        target_id=effective_request.target_model.target_id,
        generated_at=datetime.now(UTC),
        analysis_evidence_records=[
            *sink_result.analysis_evidence_records,
            *route_result.analysis_evidence_records,
        ],
        inputs=input_result.inputs,
        sink_candidates=sink_result.sink_candidates,
        cve_candidates=list(cve_result.cve_candidates),
        hypotheses=[],
        limitations=limitations,
        warnings=warnings,
    )
    validate_module2_handoff(output, effective_request)
    return build_correlation_envelope(
        output,
        correlation,
        effective_request,
        expected_trust_policy_fingerprint=trust_policy.fingerprint,
    )


async def run_pipeline(
    assessment: AssessmentConfig,
    steps: Sequence[ReconStep],
    *,
    trust_policy: CorrelationTrustPolicy,
    source_repo_path: str | None = None,
    target_id: str = "TGT-001",
    analyzer: AsyncSourceAnalysisPort | None = None,
    opengrep_payload: Mapping[str, Any] | None = None,
    include_source_routes: bool = False,
    cve_provider: VulnerabilityKnowledgeProvider | AsyncVulnerabilityKnowledgePort | None = None,
    include_dependency_manifests: bool = False,
    include_bounded_manifest_ranges: bool = False,
) -> Module2CorrelationEnvelope:
    """Run M1 recon then M2 analysis end to end, returning the sealed envelope."""
    request = await collect_m1(
        assessment,
        steps,
        target_id=target_id,
        source_repo_path=source_repo_path,
        include_source_routes=include_source_routes,
    )
    return await run_module2(
        request,
        trust_policy=trust_policy,
        analyzer=analyzer,
        opengrep_payload=opengrep_payload,
        include_source_routes=include_source_routes,
        cve_provider=cve_provider,
        include_dependency_manifests=include_dependency_manifests,
        include_bounded_manifest_ranges=include_bounded_manifest_ranges,
    )


def build_default_recon_steps(url: str, *, specialized_tool: str) -> list[ReconStep]:
    """Build the standard recon steps: probe the origin, then one deep tool.

    Delegates to `build_multi_source_recon_steps` so tool wiring lives in one
    place. Reaches for the Layer 6 tool package lazily so this module imports
    without it.
    """
    if specialized_tool == "crawl_web":
        steps = build_multi_source_recon_steps(
            url,
            profile=ReconProfile.API,
            include_whatweb=False,
            include_openapi=False,
            include_browser=False,
            include_zap_crawl=True,
        )
        return [
            ReconStep(s.tool_id, s.result_type, s.target, s.call, optional=False)
            if s.tool_id == "crawl_web"
            else s
            for s in steps
        ]
    if specialized_tool == "explore_browser":
        return build_multi_source_recon_steps(
            url,
            profile=ReconProfile.SPA,
            include_whatweb=False,
            include_openapi=False,
            include_browser=True,
            include_zap_crawl=False,
        )
    if specialized_tool == "parse_api_spec":
        return build_multi_source_recon_steps(
            url,
            profile=ReconProfile.API,
            include_whatweb=False,
            include_openapi=True,
            include_browser=False,
            include_zap_crawl=False,
        )
    raise ValueError(f"unknown specialized tool: {specialized_tool!r}")


_PROFILE_DEFAULTS: dict[ReconProfile, tuple[bool, bool, bool]] = {
    # (include_openapi, include_browser, include_zap_crawl)
    ReconProfile.STANDARD: (True, True, False),
    ReconProfile.SPA: (False, True, False),
    ReconProfile.API: (True, False, False),
    ReconProfile.FULL: (True, True, True),
}


def build_multi_source_recon_steps(
    url: str,
    *,
    profile: ReconProfile | str = ReconProfile.STANDARD,
    include_whatweb: bool = True,
    include_openapi: bool | None = None,
    include_browser: bool | None = None,
    include_zap_crawl: bool | None = None,
    include_js_bundles: bool = False,
    include_graphql: bool = False,
    include_html_spider: bool = False,
    graphql_path: str = "/graphql",
    auth: ReconAuthConfig | None = None,
    openapi_paths: Sequence[str] = OPENAPI_PATHS,
    browser_max_pages: int = 25,
    browser_max_depth: int = 3,
    html_spider_max_pages: int = 25,
    html_spider_max_depth: int = 2,
) -> list[ReconStep]:
    """Build composable multi-source Module 1 recon steps.

    Combines passive HTTP probing, optional WhatWeb technology fingerprinting
    (populates `TargetModel.technologies` without ever passing credentials on
    CLI argv), optional OpenAPI discovery, optional/required Playwright browser
    exploration, optional JS bundle surface extraction, optional read-only
    GraphQL introspection, and optional ZAP crawling.
    """
    from mcp_servers.websec_tools import probes
    from mcp_servers.websec_tools.recon import (
        browser,
        graphql,
        html_spider,
        js_bundle,
        openapi,
        whatweb,
        zap,
    )

    resolved_profile = ReconProfile(profile) if isinstance(profile, str) else profile
    def_openapi, def_browser, def_zap = _PROFILE_DEFAULTS[resolved_profile]
    use_openapi = def_openapi if include_openapi is None else include_openapi
    use_browser = def_browser if include_browser is None else include_browser
    use_zap = def_zap if include_zap_crawl is None else include_zap_crawl

    http_headers = auth.to_http_headers() if auth is not None else None
    steps: list[ReconStep] = [
        ReconStep(
            "probe_http",
            "HTTPProbeResult",
            url,
            lambda h=http_headers: probes.probe_http(url, headers=h),
            optional=False,
        )
    ]

    if include_whatweb:
        # Never forward credentials to WhatWeb CLI argv (avoids process-list exposure).
        steps.append(
            ReconStep(
                "fingerprint_web",
                "WHATWEB_FINGERPRINT",
                url,
                lambda: whatweb.fingerprint_web(url),
                optional=True,
            )
        )

    if use_openapi:
        for suffix in openapi_paths:
            candidate = url.rstrip("/") + suffix
            steps.append(
                ReconStep(
                    "parse_api_spec",
                    "OPENAPI_SPEC",
                    candidate,
                    lambda c=candidate, h=http_headers: openapi.parse_api_spec(c, headers=h),
                    optional=True,
                )
            )

    if use_browser:
        storage_state = auth.storage_state_path if auth is not None else None
        steps.append(
            ReconStep(
                "explore_browser",
                "BROWSER_FLOW",
                url,
                lambda h=http_headers, ss=storage_state: browser.explore_browser(
                    url,
                    actions=[],
                    max_pages=browser_max_pages,
                    max_depth=browser_max_depth,
                    extra_headers=h,
                    storage_state_path=ss,
                ),
                optional=(resolved_profile != ReconProfile.SPA),
            )
        )

    if use_zap:
        steps.append(
            ReconStep(
                "crawl_web",
                "ZAP_CRAWL",
                url,
                lambda: zap.crawl_web(url),
                optional=True,
            )
        )

    if include_js_bundles:
        steps.append(
            ReconStep(
                "extract_js_bundle_surface",
                "JS_BUNDLE_SURFACE",
                url,
                lambda h=http_headers: js_bundle.extract_js_bundle_surface(url, headers=h),
                optional=True,
            )
        )

    if include_html_spider:
        steps.append(
            ReconStep(
                "crawl_html_surface",
                "HTML_SPIDER",
                url,
                lambda h=http_headers: html_spider.crawl_html_surface(
                    url,
                    headers=h,
                    max_pages=html_spider_max_pages,
                    max_depth=html_spider_max_depth,
                ),
                optional=True,
            )
        )

    if include_graphql:
        gql_url = url.rstrip("/") + "/" + graphql_path.lstrip("/")
        steps.append(
            ReconStep(
                "introspect_graphql",
                "GRAPHQL_INTROSPECTION",
                gql_url,
                lambda u=gql_url, h=http_headers: graphql.introspect_graphql(u, headers=h),
                optional=True,
            )
        )

    return steps


def _parse_cookie_header(cookie_header: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in cookie_header.split(";"):
        name, sep, value = part.strip().partition("=")
        if sep and name.strip():
            cookies[name.strip()] = value
    return cookies


async def bootstrap_recon_auth(
    *,
    login_url: str,
    authorized_scope: Sequence[str],
    json_body: Mapping[str, Any] | None = None,
    form_body: Mapping[str, str] | None = None,
    token_json_path: str | None = None,
    token_header_name: str = "Authorization",
    token_prefix: str = "Bearer ",
    timeout_seconds: float = 15.0,
    transport: Any = None,
) -> ReconAuthConfig:
    """Authenticate against an in-scope login endpoint via AuthSessionManager."""
    import json

    from .recon.auth_bootstrap import (
        MAX_AUTH_RESPONSE_BYTES,
        AuthBootstrapConfig,
        AuthBootstrapError,
        AuthSessionManager,
        _extract_json_path,
        _read_bounded_bytes,
        _validate_header_pair,
    )

    if json_body is None and form_body is None:
        raise ValueError("bootstrap_recon_auth requires either json_body or form_body")

    use_json = json_body is not None
    cfg = AuthBootstrapConfig(
        mode="json_api" if use_json else "html_form",
        login_url=login_url,
        payload=dict(json_body) if json_body is not None else {},
        form_fields=dict(form_body) if form_body is not None else {},
        token_path=token_json_path or "token",
        header_name=token_header_name,
        header_prefix=token_prefix,
        timeout_seconds=timeout_seconds,
    )

    try:
        mgr = AuthSessionManager(
            cfg,
            target_url=login_url,
            authorized_scope=authorized_scope,
            transport=transport,
        )
        if (use_json and token_json_path) or (not use_json and not token_json_path):
            result = await mgr.bootstrap()
            headers = dict(result.headers)
            cookie_hdr = headers.pop("Cookie", "")
            cookies = _parse_cookie_header(cookie_hdr) if cookie_hdr else {}
            return ReconAuthConfig(headers=headers, cookies=cookies)

        resolved_url = mgr._resolve_in_scope_url(login_url)
        post_kwargs: dict[str, Any] = (
            {"json": dict(json_body)} if json_body is not None else {"data": dict(form_body or {})}
        )
        async with (
            mgr._build_client() as client,
            client.stream("POST", resolved_url, **post_kwargs) as resp,
        ):
            status_code = resp.status_code
            raw_body = await _read_bounded_bytes(resp, MAX_AUTH_RESPONSE_BYTES)
            cookies = dict(resp.cookies.items())
        if status_code >= 400:
            raise ValueError(f"login endpoint rejected credentials (HTTP {status_code})")

        headers = {}
        if token_json_path:
            try:
                body_json = json.loads(raw_body.decode("utf-8", errors="replace"))
            except Exception as exc:
                msg = f"login response was not valid JSON (status {status_code})"
                raise ValueError(msg) from exc
            token = _extract_json_path(body_json, token_json_path)
            if not token:
                raise ValueError(f"token_json_path {token_json_path!r} not found in login response")
            h_name, h_val = _validate_header_pair(token_header_name, f"{token_prefix}{token}")
            headers[h_name] = h_val
        return ReconAuthConfig(headers=headers, cookies=cookies)
    except AuthBootstrapError as exc:
        raise ValueError(str(exc)) from exc
