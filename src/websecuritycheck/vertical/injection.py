"""LAYER 1 (vertical) — the typed entry point for the A05 injection vertical.

One instance per model and scope; one :meth:`InjectionScanner.scan` call runs
the whole vertical and returns a typed :class:`InjectionReport`:

    M1  recon           — crawl the running target, note the source repo
    M2  opengrep taint  — read the source, find sinks, bind them to endpoints,
                          generate hypotheses
    M3  tactic-plan +   — per category: plan (LLM reads the sink to derive
        validate          injection hints), then sqlmap / dalfox against the live
                          target -> CONFIRMED / NOT_CONFIRMED / INCONCLUSIVE

Design rules carried over from the passive checks: the **model never sets a
verdict** (the validator does), the **scope guard runs before every tool call**,
and **a hypothesis with no wired validator is reported, never dropped**.

This vertical sends active payloads, so a :class:`ScopeApprovalRecord` is
mandatory — ``scope`` + ``approved_by`` are required, not advisory.
"""

from __future__ import annotations

import asyncio
import contextvars
import json
import os
import tempfile
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

from ..analysis import (
    DEFAULT_A05_RULESETS_DIR,
    LocalOpengrepAdapter,
    build_reviewed_a05_trust_policy,
)
from ..domain import AssessmentConfig, Id, ScopeApprovalRecord, TestingMode
from ..domain.analysis_models import VulnerabilityCategory
from ..domain.models import BrowserExecutionPolicy, ExecutionPolicy, HttpExecutionPolicy
from ..hypothesis import generate_hypotheses
from ..pipeline import (
    ReconAuthConfig,
    ReconProfile,
    build_multi_source_recon_steps,
    collect_m1_with_diagnostics,
    run_module2,
)
from ..policy.redaction import redact_text
from ..results.render_injection_html import render_injection_pdf, write_injection_report
from ..results.render_injection_json import (
    build_injection_json_payload,
    render_injection_json,
    write_injection_json,
)
from ..tactic_planning.stage_a import FileTacticRegistry, RecordedWstgAdapter
from ..tactic_planning.stage_b import (
    FakePlanner,
    PlanningStatus,
    StrandsPlanner,
    build_m3_handoff,
    prepare_validation_plan,
)
from ..validation import ValidationPlanExecutor
from ..validation.resolvers import InMemoryRequestMaterializer, ResolvedAuthContext
from ._wiring import CategorySpec, default_lab_wiring

#: Categories with a static hypothesis but no wired validator yet. They are
#: reported for manual review, never silently dropped. The SAFE_HTTP vertical
#: validates CODE/SSTI/CRLF/NoSQL/CMDi, while LDAP/ORM injection remains out
#: of scope until a dedicated validator is wired.
REVIEW_CATEGORIES: frozenset[VulnerabilityCategory] = frozenset()

#: Caller-friendly names -> domain category.
_CATEGORY_ALIASES: dict[str, VulnerabilityCategory] = {
    "sqli": VulnerabilityCategory.SQL_INJECTION,
    "sql": VulnerabilityCategory.SQL_INJECTION,
    "sql_injection": VulnerabilityCategory.SQL_INJECTION,
    "xss": VulnerabilityCategory.XSS,
    "code": VulnerabilityCategory.CODE_INJECTION,
    "code_injection": VulnerabilityCategory.CODE_INJECTION,
    "ssti": VulnerabilityCategory.SSTI,
    "crlf": VulnerabilityCategory.CRLF_INJECTION,
    "crlf_injection": VulnerabilityCategory.CRLF_INJECTION,
    "nosql": VulnerabilityCategory.NOSQL_INJECTION,
    "nosql_injection": VulnerabilityCategory.NOSQL_INJECTION,
    "cmdi": VulnerabilityCategory.OS_COMMAND_INJECTION,
    "os_command_injection": VulnerabilityCategory.OS_COMMAND_INJECTION,
}


def _resolve_category(name: str) -> VulnerabilityCategory:
    key = name.strip().lower()
    if key not in _CATEGORY_ALIASES:
        raise ValueError(
            f"unknown category {name!r}; known: {sorted(_CATEGORY_ALIASES)}"
        )
    return _CATEGORY_ALIASES[key]


# --------------------------------------------------------------------------- #
# Result types (typed, no coupling to tests/ or examples/)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class InjectionFinding:
    """One endpoint M3 actually validated."""

    category: str
    verdict: str  # CONFIRMED | NOT_CONFIRMED | INCONCLUSIVE | ERROR
    method: str | None
    path: str | None
    parameter: str | None
    tool: str
    sink_file: str | None
    sink_line: int | None
    sink_code: str | None
    rationale: str | None


@dataclass(frozen=True)
class NotValidatedItem:
    """A hypothesis that was not tested (no validator, or planning not READY)."""

    category: str
    method: str | None
    path: str | None
    parameter: str | None
    sink_file: str | None
    sink_line: int | None
    sink_code: str | None
    status: str
    reason: str


@dataclass(frozen=True)
class LlmUsageSummary:
    """Measured LLM token usage and estimated USD cost for one scan."""

    model: str = "fake:deterministic"
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    total_tokens: int = 0
    estimated_cost_usd: float | None = 0.0
    pricing_basis: str | None = "deterministic ($0.00)"

    def to_dict(self) -> dict[str, object]:
        return {
            "model": self.model,
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "total_tokens": self.total_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
            "pricing_basis": self.pricing_basis,
        }


#: Published per-1M-token USD rates: (input, cached_input, output).
_MODEL_PRICING_PER_MILLION_USD: dict[str, tuple[float, float, float]] = {
    "gpt-6.1-terra": (1.00, 0.05, 5.00),
    "gpt-5.4": (2.50, 0.25, 15.00),
    "gpt-5.2": (1.75, 0.18, 14.00),
    "gpt-5-mini": (0.25, 0.025, 2.00),
    "gpt-5": (1.25, 0.125, 10.00),
    "gpt-4o-mini": (0.15, 0.075, 0.60),
    "gpt-4o": (2.50, 1.25, 10.00),
    "gpt-4.1-nano": (0.10, 0.025, 0.40),
    "gpt-4.1-mini": (0.40, 0.10, 1.60),
    "gpt-4.1": (2.00, 0.50, 8.00),
    "o4-mini": (1.10, 0.275, 4.40),
    "o3-mini": (1.10, 0.55, 4.40),
}


def estimate_llm_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cached_input_tokens: int = 0,
) -> tuple[float | None, str | None]:
    """Estimate USD cost from measured token counts using published API rates."""
    raw = (model or "").strip().lower()
    if not raw or raw.startswith("fake:") or raw == "deterministic":
        return (0.0, "deterministic ($0.00)")

    _, _, model_id = raw.partition(":")
    normalized = (model_id or raw).strip()

    # Longest-prefix match so "gpt-4o-mini" matches before "gpt-4o".
    matched_key = next(
        (
            key
            for key in sorted(_MODEL_PRICING_PER_MILLION_USD, key=len, reverse=True)
            if normalized == key or normalized.startswith(f"{key}-")
        ),
        None,
    )
    if matched_key is None:
        return (None, None)

    in_rate, cached_rate, out_rate = _MODEL_PRICING_PER_MILLION_USD[matched_key]
    cached = max(0, min(cached_input_tokens, input_tokens))
    uncached = max(0, input_tokens - cached)
    cost = (
        (uncached / 1_000_000.0) * in_rate
        + (cached / 1_000_000.0) * cached_rate
        + (max(0, output_tokens) / 1_000_000.0) * out_rate
    )
    basis = f"{matched_key} (${in_rate:g}/${out_rate:g} per 1M)"
    return (round(cost, 6), basis)


_ACTIVE_METERED_PLANNER: contextvars.ContextVar[_MeteredPlanner | None] = contextvars.ContextVar(
    "wsc_active_metered_planner", default=None
)
_OPENAI_HOOK_LOCK = threading.Lock()


def _prepare_hypothesis_plan_safely(
    prepare_fn: Callable[..., object],
    *args: object,
    **kwargs: object,
) -> tuple[object | None, str | None, str | None]:
    """Run Stage B planning for one hypothesis, isolating unexpected exceptions."""
    try:
        return prepare_fn(*args, **kwargs), None, None
    except Exception as exc:
        safe_msg = redact_text(str(exc), max_chars=240)
        return (
            None,
            "PLANNING_ERROR",
            f"planning raised {type(exc).__name__}: {safe_msg}; nothing sent to the target.",
        )


def _install_openai_parse_usage_hooks() -> None:
    """Install a single idempotent, thread-safe usage hook on OpenAI AsyncCompletions.parse."""
    with _OPENAI_HOOK_LOCK:
        for mod_name in (
            "openai.resources.beta.chat.completions",
            "openai.resources.chat.completions",
        ):
            try:
                mod = __import__(mod_name, fromlist=["AsyncCompletions"])
                cls = getattr(mod, "AsyncCompletions", None)
                orig = getattr(cls, "parse", None) if cls is not None else None
                if orig is None or getattr(orig, "_wsc_metered_hook", False):
                    continue

                async def _wrapped_parse(client_self, *args, _orig=orig, **kwargs):
                    resp = await _orig(client_self, *args, **kwargs)
                    recorder = _ACTIVE_METERED_PLANNER.get()
                    usage = getattr(resp, "usage", None)
                    if recorder is not None and usage is not None:
                        recorder._captured_via_sdk = True
                        recorder._record_usage(usage)
                    return resp

                _wrapped_parse._wsc_metered_hook = True  # type: ignore[attr-defined]
                cls.parse = _wrapped_parse  # type: ignore[method-assign]
            except Exception:
                continue


class _MeteredPlanner:
    """Non-invasive, thread-safe wrapper around StrandsPlanner recording real token usage."""

    def __init__(self, delegate, model: str) -> None:
        self._delegate = delegate
        self.model = model
        self.calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.cached_input_tokens = 0
        self.total_tokens = 0
        self._captured_via_sdk = False

    def _record_usage(self, usage: object) -> None:
        if usage is None:
            return
        if isinstance(usage, dict):
            in_tok = int(usage.get("prompt_tokens") or usage.get("inputTokens") or 0)
            out_tok = int(usage.get("completion_tokens") or usage.get("outputTokens") or 0)
            tot_tok = int(
                usage.get("total_tokens") or usage.get("totalTokens") or (in_tok + out_tok)
            )
            details = usage.get("prompt_tokens_details") or {}
            cached = int(details.get("cached_tokens") or 0) if isinstance(details, dict) else 0
        else:
            in_tok = int(
                getattr(usage, "prompt_tokens", None) or getattr(usage, "inputTokens", 0) or 0
            )
            out_tok = int(
                getattr(usage, "completion_tokens", None)
                or getattr(usage, "outputTokens", 0)
                or 0
            )
            tot_tok = int(
                getattr(usage, "total_tokens", None)
                or getattr(usage, "totalTokens", 0)
                or (in_tok + out_tok)
            )
            details = getattr(usage, "prompt_tokens_details", None)
            cached = int(getattr(details, "cached_tokens", 0) or 0) if details is not None else 0

        self.input_tokens += in_tok
        self.output_tokens += out_tok
        self.cached_input_tokens += cached
        self.total_tokens += tot_tok

    def plan(self, context, *, attempt: int = 0, feedback=()):
        self.calls += 1
        self._captured_via_sdk = False
        _install_openai_parse_usage_hooks()

        prev_agent, prev_agent_usage = self._snapshot_agent_usage()
        token = _ACTIVE_METERED_PLANNER.set(self)
        try:
            return self._delegate.plan(context, attempt=attempt, feedback=feedback)
        finally:
            _ACTIVE_METERED_PLANNER.reset(token)
            if not self._captured_via_sdk:
                curr_agent, curr = self._snapshot_agent_usage()
                if curr_agent is not None:
                    if curr_agent is prev_agent:
                        d_in = max(0, curr[0] - prev_agent_usage[0])
                        d_out = max(0, curr[1] - prev_agent_usage[1])
                        d_tot = max(0, curr[2] - prev_agent_usage[2])
                    else:
                        d_in, d_out, d_tot = curr[0], curr[1], curr[2]
                    if d_in or d_out or d_tot:
                        self.input_tokens += d_in
                        self.output_tokens += d_out
                        self.total_tokens += d_tot or (d_in + d_out)

    def _snapshot_agent_usage(self) -> tuple[object | None, tuple[int, int, int]]:
        agent = getattr(self._delegate, "_last_agent", None) or getattr(
            self._delegate, "_agent", None
        )
        metrics = getattr(agent, "event_loop_metrics", None)
        usage = getattr(metrics, "accumulated_usage", None)
        if usage is None:
            return agent, (0, 0, 0)
        if isinstance(usage, dict):
            return agent, (
                int(usage.get("inputTokens") or 0),
                int(usage.get("outputTokens") or 0),
                int(usage.get("totalTokens") or 0),
            )
        return agent, (
            int(getattr(usage, "inputTokens", 0) or 0),
            int(getattr(usage, "outputTokens", 0) or 0),
            int(getattr(usage, "totalTokens", 0) or 0),
        )

    def summary(self) -> LlmUsageSummary:
        cost, basis = estimate_llm_cost_usd(
            self.model,
            self.input_tokens,
            self.output_tokens,
            cached_input_tokens=self.cached_input_tokens,
        )
        return LlmUsageSummary(
            model=self.model,
            calls=self.calls,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cached_input_tokens=self.cached_input_tokens,
            total_tokens=self.total_tokens or (self.input_tokens + self.output_tokens),
            estimated_cost_usd=cost,
            pricing_basis=basis,
        )


@dataclass
class InjectionReport:
    """The structured outcome of one :meth:`InjectionScanner.scan`."""

    status: str  # confirmed_vulnerable | issues_found | partial | failed
    target: str
    findings: list[InjectionFinding] = field(default_factory=list)
    not_validated: list[NotValidatedItem] = field(default_factory=list)
    out_of_scope: dict[str, int] = field(default_factory=dict)
    trace: list[str] = field(default_factory=list)
    use_llm: bool = True
    llm_usage: LlmUsageSummary = field(default_factory=LlmUsageSummary)
    # Raw dicts kept so the proven HTML/PDF renderer can consume them. The
    # renderer still lives in examples/ (milestone 3 moves it to results/).
    _raw_findings: list[dict] = field(default_factory=list, repr=False)
    _raw_pending: list[dict] = field(default_factory=list, repr=False)
    _html: str | None = field(default=None, repr=False)

    @property
    def confirmed(self) -> list[InjectionFinding]:
        return [f for f in self.findings if f.verdict == "CONFIRMED"]

    def render_html(self, path: str | Path, *, title: str | None = None) -> str:
        """Render a self-contained, CSP-protected HTML report."""
        now = datetime.now()
        generated = (
            now.strftime("%b ")
            + str(now.day)
            + now.strftime(", %Y · ")
            + now.strftime("%I:%M %p").lstrip("0")
        )
        self._html = write_injection_report(
            Path(path),
            self._raw_findings,
            pending=self._raw_pending,
            use_llm=self.use_llm,
            target=self.target,
            title=title or "A05 Injection — live verdict",
            generated=generated,
        )
        return self._html

    def render_pdf(self, path: str | Path) -> bool:
        """Render a PDF via headless Chromium with JavaScript disabled."""
        if self._html is None:
            with tempfile.TemporaryDirectory() as tmp:
                self.render_html(Path(tmp) / "report.html")
        return asyncio.run(render_injection_pdf(self._html or "", Path(path)))

    def to_json_dict(self) -> dict:
        """Return a redacted JSON-serializable representation of this report."""
        return build_injection_json_payload(self)

    def to_json(self, *, indent: int = 2) -> str:
        """Serialize this report as redacted structured JSON."""
        return render_injection_json(self, indent=indent)

    def write_json(self, path: str | Path, *, indent: int = 2) -> Path:
        """Atomically write redacted structured JSON using ``safe_write_text``."""
        return write_injection_json(self, path, indent=indent)


# --------------------------------------------------------------------------- #
# The scanner
# --------------------------------------------------------------------------- #
class InjectionScanner:
    """Entry point for the active injection vertical. One instance per model."""

    def __init__(
        self,
        model: str = "openai:gpt-4o",
        *,
        scope: list[str] | None = None,
        deterministic: bool = False,
        env_file: str | Path | None = ".env",
    ) -> None:
        self.model = model
        self.scope = list(scope) if scope else None
        self.deterministic = deterministic
        self.env_file = env_file

    def scan(
        self,
        *,
        target: str,
        source: str | Path,
        auth: dict[str, str] | None = None,
        categories: list[str] | None = None,
        scope: list[str] | None = None,
        approved_by: str = "injection-scanner",
        wiring: dict[VulnerabilityCategory, CategorySpec] | None = None,
    ) -> InjectionReport:
        """Run M1 -> M2 -> M3 against ``target`` using ``source`` (white-box).

        ``source`` is read locally by opengrep and never leaves the machine;
        only small sink snippets reach the LLM planner. ``target`` receives
        active payloads, so ``scope`` (defaulting to ``[target]``) and
        ``approved_by`` gate the run.
        """
        scope = scope or self.scope or [target]
        wiring = wiring or default_lab_wiring()
        wanted = (
            [_resolve_category(c) for c in categories]
            if categories
            else [*wiring, VulnerabilityCategory.OS_COMMAND_INJECTION]
        )
        return asyncio.run(
            self._scan(
                target=target,
                source=Path(source).resolve(),
                auth=dict(auth or {}),
                scope=list(scope),
                approved_by=approved_by,
                wanted=wanted,
                wiring=wiring,
            )
        )

    async def _scan(
        self,
        *,
        target: str,
        source: Path,
        auth: dict[str, str],
        scope: list[str],
        approved_by: str,
        wanted: list[VulnerabilityCategory],
        wiring: dict[VulnerabilityCategory, CategorySpec],
    ) -> InjectionReport:
        trace: list[str] = []

        # --- 1. M1 recon against the live target -------------------------- #
        assessment = AssessmentConfig(
            assessment_id=Id("ASM-001"),
            target=target,  # type: ignore[arg-type]
            authorized_scope=scope,
            scope_approval=ScopeApprovalRecord(
                is_approved=True,
                approved_by=approved_by,
                approval_timestamp=datetime.now(UTC),
                scope_signature_hash="0" * 64,
            ),
            testing_mode=TestingMode.WHITEBOX,
            source_repository_ref=str(source),
        )
        steps = build_multi_source_recon_steps(
            target,
            profile=ReconProfile.STANDARD,
            include_whatweb=False,
            include_openapi=True,
            include_browser=False,
            include_html_spider=True,
            html_spider_max_pages=40,
            html_spider_max_depth=3,
            include_js_bundles=True,
            include_graphql=True,
            auth=ReconAuthConfig(headers=auth) if auth else None,
        )
        collected = await collect_m1_with_diagnostics(
            assessment,
            steps,
            target_id="TGT-001",
            source_repo_path=str(source),
            include_source_routes=True,
        )
        request = collected.request
        n_endpoints = len(request.target_model.endpoints)
        trace.append(f"M1: {n_endpoints} endpoints discovered at {target}")

        # --- 2. M2 opengrep taint over the source ------------------------- #
        envelope = await run_module2(
            request,
            trust_policy=build_reviewed_a05_trust_policy(),
            analyzer=LocalOpengrepAdapter(ruleset_path=str(DEFAULT_A05_RULESETS_DIR)),
            include_source_routes=True,
        )
        generation = generate_hypotheses(
            envelope.output, envelope.correlation.records
        )
        trace.append(
            f"M2: {len(envelope.output.sink_candidates)} sinks, "
            f"{len(generation.hypotheses)} hypotheses"
        )
        unique_hypotheses = _dedupe_hypotheses(generation.hypotheses, envelope, request)
        dropped_dups = len(generation.hypotheses) - len(unique_hypotheses)
        if dropped_dups > 0:
            trace.append(
                f"M2 dedupe: {len(generation.hypotheses)} -> {len(unique_hypotheses)} "
                f"unique hypothesis(es) ({dropped_dups} duplicate(s) collapsed)"
            )

        # --- planner / executor (shared) ---------------------------------- #
        use_llm = not self.deterministic
        if use_llm:
            self._load_dotenv()
            if not os.environ.get("OPENAI_API_KEY"):
                trace.append("M3: no OPENAI_API_KEY; falling back to deterministic")
                use_llm = False
        model_name = (
            os.getenv("WEBSEC_MODEL", self.model) if use_llm else "fake:deterministic"
        )
        shared_planner = (
            _MeteredPlanner(StrandsPlanner(model_name), model=model_name)
            if use_llm
            else None
        )

        materializer = InMemoryRequestMaterializer()
        if auth:
            materializer.register_auth(
                "scan-auth", ResolvedAuthContext(headers=dict(auth))
            )
        executor = ValidationPlanExecutor(
            authorized_scope=scope,
            policy=ExecutionPolicy(
                http_policy=HttpExecutionPolicy(allowed_methods=["GET", "POST", "PUT", "PATCH"]),
                browser_policy=BrowserExecutionPolicy(enabled=True, allow_javascript=True),
            ),
            materializer=materializer,
        )
        ep_path = {e.endpoint_id: e.path for e in request.target_model.endpoints}

        # --- 3. Plan + execute each wanted category ----------------------- #
        findings: list[InjectionFinding] = []
        raw_findings: list[dict] = []
        pending: list[NotValidatedItem] = []
        raw_pending: list[dict] = []

        handled: set[VulnerabilityCategory] = set()
        for category in wanted:
            if category == VulnerabilityCategory.OS_COMMAND_INJECTION:
                handled.add(category)
                hyps = [
                    h
                    for h in unique_hypotheses
                    if h.vulnerability_category == category
                ]
                trace.append(
                    f"M3 OS Command Injection: {len(hyps)} hypothesis(es) via safe-http-verify"
                )
                for idx, hypothesis in enumerate(hyps, start=1):
                    handoff = _normalize_form_method(
                        _build_cmdi_handoff(
                            hypothesis,
                            envelope,
                            request,
                            target=target,
                            auth_ref="scan-auth" if auth else None,
                        )
                    )
                    _attach_seed_request(
                        handoff,
                        materializer=materializer,
                        endpoint=_endpoint_of(request, hypothesis),
                        inputs=getattr(envelope.output, "inputs", ()),
                        seed_ref=f"seed-cmdi-{idx}",
                        auth_headers=auth,
                    )
                    result = await executor.execute_handoff(handoff)
                    sink = _sink_of(envelope, hypothesis)
                    endpoint = _endpoint_of(request, hypothesis)
                    resolved_ep = (handoff.get("resolved_target") or {}).get("endpoint") or {}
                    findings.append(
                        InjectionFinding(
                            category="OS Command Injection",
                            verdict=result.outcome.value,
                            method=resolved_ep.get("method")
                            or (endpoint.method if endpoint else None),
                            path=ep_path.get(hypothesis.target_endpoint_id or "")
                            or hypothesis.target_endpoint_id,
                            parameter=_param_of(envelope, hypothesis),
                            tool="safe-http-verify",
                            sink_file=sink.file_path if sink else None,
                            sink_line=sink.start_line if sink else None,
                            sink_code=sink.code_window if sink else None,
                            rationale=hypothesis.rationale,
                        )
                    )
                    raw_findings.append(
                        {
                            "category": "OS Command Injection",
                            "handoff": handoff,
                            "result": result,
                            "sink_code": sink.code_window if sink else None,
                            "rationale": hypothesis.rationale,
                        }
                    )
                continue

            spec = wiring.get(category)
            if spec is None:
                # No validator wired: report, do not test.
                continue
            handled.add(category)
            hyps = [
                h
                for h in unique_hypotheses
                if h.vulnerability_category == category
            ]
            planner = shared_planner if use_llm else FakePlanner(spec.det_draft)
            trace.append(f"M3 {spec.label}: {len(hyps)} hypothesis(es) via {spec.tool}")
            for idx, hypothesis in enumerate(hyps, start=1):
                with tempfile.TemporaryDirectory() as tmp:
                    prep, prep_err_status, prep_err_reason = _prepare_hypothesis_plan_safely(
                        prepare_validation_plan,
                        generation,
                        hypothesis.hypothesis_id,
                        envelope,
                        request,
                        category=category,
                        registry=FileTacticRegistry(Path(tmp) / "reg"),
                        author=spec.author,
                        planner=planner,
                        wstg_adapter=RecordedWstgAdapter(spec.wstg_dir),
                        safety_policy=spec.policy,
                        model_name=model_name,
                    )
                if prep_err_status is not None or prep is None:
                    item = self._pending(
                        hypothesis,
                        envelope,
                        request,
                        status=prep_err_status or "PLANNING_ERROR",
                        reason=prep_err_reason or "planning failed; nothing sent to the target.",
                    )
                    pending.append(item)
                    raw_pending.append(self._pending_raw(item, hypothesis))
                    continue
                if prep.status != PlanningStatus.READY or prep.plan is None:
                    codes = [getattr(e, "code", str(e)) for e in prep.errors]
                    sval = getattr(prep.status, "value", str(prep.status))
                    reason = (
                        f"planning did not reach READY ({sval}"
                        + (f": {', '.join(map(str, codes))}" if codes else "")
                        + "); nothing sent to the target."
                    )
                    item = self._pending(
                        hypothesis, envelope, request,
                        status=f"PLANNING_{sval}", reason=reason,
                    )
                    pending.append(item)
                    raw_pending.append(self._pending_raw(item, hypothesis))
                    continue
                handoff = _normalize_form_method(
                    build_m3_handoff(
                        prep.plan, envelope=envelope, request=request, hypothesis=hypothesis
                    )
                )
                if category == VulnerabilityCategory.SQL_INJECTION:
                    handoff = _normalize_sqli_handoff(handoff)
                if auth:
                    handoff["resolved_target"]["auth_ref"] = "scan-auth"
                _attach_seed_request(
                    handoff,
                    materializer=materializer,
                    endpoint=_endpoint_of(request, hypothesis),
                    inputs=getattr(envelope.output, "inputs", ()),
                    seed_ref=f"seed-{category.value.lower()}-{idx}",
                    auth_headers=auth,
                )
                result = await executor.execute_handoff(handoff)
                sink = _sink_of(envelope, hypothesis)
                endpoint = _endpoint_of(request, hypothesis)
                resolved_ep = (handoff.get("resolved_target") or {}).get("endpoint") or {}
                findings.append(
                    InjectionFinding(
                        category=spec.label,
                        verdict=result.outcome.value,
                        method=resolved_ep.get("method")
                        or (endpoint.method if endpoint else None),
                        path=ep_path.get(hypothesis.target_endpoint_id or "")
                        or hypothesis.target_endpoint_id,
                        parameter=_param_of(envelope, hypothesis),
                        tool=spec.tool,
                        sink_file=sink.file_path if sink else None,
                        sink_line=sink.start_line if sink else None,
                        sink_code=sink.code_window if sink else None,
                        rationale=hypothesis.rationale,
                    )
                )
                raw_findings.append(
                    {
                        "category": spec.label,
                        "handoff": handoff,
                        "result": result,
                        "sink_code": sink.code_window if sink else None,
                        "rationale": hypothesis.rationale,
                    }
                )

        # --- hypotheses we did not validate ------------------------------- #
        out_of_scope: dict[str, int] = {}
        tools = " / ".join(
            wiring[c].tool for c in handled if c in wiring
        ) or "no validator"
        for hypothesis in unique_hypotheses:
            cat = hypothesis.vulnerability_category
            if cat in handled:
                continue
            if cat not in REVIEW_CATEGORIES:
                key = cat.value
                out_of_scope[key] = out_of_scope.get(key, 0) + 1
                continue
            item = self._pending(
                hypothesis, envelope, request,
                status="NOT_VALIDATED",
                reason=(
                    f"no automated validator is wired for {cat.value} yet "
                    f"(this run validates with {tools} only); not tested."
                ),
            )
            pending.append(item)
            raw_pending.append(self._pending_raw(item, hypothesis))

        status = _derive_status(findings, pending, unique_hypotheses)
        llm_usage = (
            shared_planner.summary()
            if shared_planner is not None
            else LlmUsageSummary(model=model_name)
        )
        if use_llm:
            cost_str = (
                f"${llm_usage.estimated_cost_usd:.4f}"
                if llm_usage.estimated_cost_usd is not None
                else "unknown"
            )
            trace.append(
                f"M3 LLM usage ({llm_usage.model}): {llm_usage.calls} calls, "
                f"{llm_usage.input_tokens} in / {llm_usage.output_tokens} out "
                f"({llm_usage.total_tokens} total), est. {cost_str}"
            )
        else:
            trace.append("M3 LLM usage (deterministic): 0 calls, 0 tokens, $0.0000")
        if out_of_scope:
            trace.append(
                "out of scope: "
                + ", ".join(f"{n} {c}" for c, n in sorted(out_of_scope.items()))
            )
        return InjectionReport(
            status=status,
            target=target,
            findings=findings,
            not_validated=pending,
            out_of_scope=out_of_scope,
            trace=trace,
            use_llm=use_llm,
            llm_usage=llm_usage,
            _raw_findings=raw_findings,
            _raw_pending=raw_pending,
        )

    # -- helpers ----------------------------------------------------------- #
    def _load_dotenv(self) -> None:
        if not self.env_file:
            return
        env_path = Path(self.env_file)
        if not env_path.is_absolute():
            env_path = Path(__file__).resolve().parents[3] / env_path
        if not env_path.exists():
            return
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))

    @staticmethod
    def _pending(hypothesis, envelope, request, *, status: str, reason: str) -> NotValidatedItem:
        endpoint = _endpoint_of(request, hypothesis)
        sink = _sink_of(envelope, hypothesis)
        return NotValidatedItem(
            category=hypothesis.vulnerability_category.value,
            method=endpoint.method if endpoint else None,
            path=endpoint.path if endpoint else hypothesis.target_endpoint_id,
            parameter=_param_of(envelope, hypothesis),
            sink_file=sink.file_path if sink else None,
            sink_line=sink.start_line if sink else None,
            sink_code=sink.code_window if sink else None,
            status=status,
            reason=reason,
        )

    @staticmethod
    def _pending_raw(item: NotValidatedItem, hypothesis) -> dict:
        """The dict shape examples/lab_report.write_report expects for pending."""
        return {
            "hypothesis_id": hypothesis.hypothesis_id,
            "category": item.category,
            "method": item.method,
            "path": item.path,
            "parameter": item.parameter,
            "location": None,
            "sink_kind": None,
            "sink_file": item.sink_file,
            "sink_line": item.sink_line,
            "rule_id": None,
            "sink_code": item.sink_code,
            "confidence": hypothesis.confidence.value,
            "relationship": hypothesis.sink_relationship.value,
            "rationale": hypothesis.rationale,
            "missing": list(hypothesis.missing_evidence or []),
            "status": item.status,
            "reason": item.reason,
        }


def _sink_of(envelope, hypothesis):
    return next(
        (s for s in envelope.output.sink_candidates if s.sink_id == hypothesis.sink_ref),
        None,
    )


def _endpoint_of(request, hypothesis):
    return next(
        (
            e
            for e in request.target_model.endpoints
            if e.endpoint_id == hypothesis.target_endpoint_id
        ),
        None,
    )


def _param_of(envelope, hypothesis):
    inp = next(
        (i for i in envelope.output.inputs if i.input_id == hypothesis.input_ref),
        None,
    )
    return inp.parameter_name if inp else hypothesis.input_ref


_CONFIDENCE_RANK: dict[str, int] = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
_RELATIONSHIP_RANK: dict[str, int] = {
    "STATIC_TAINT_FLOW_FOUND": 2,
    "ROUTE_HANDLER_CO_LOCATED": 1,
}


def _hypothesis_dedupe_key(
    hypothesis, envelope, request
) -> tuple[str, str, str, str, str]:
    cat_obj = getattr(hypothesis, "vulnerability_category", "")
    category = str(getattr(cat_obj, "value", cat_obj) or "").upper()
    endpoint = _endpoint_of(request, hypothesis)
    inp = next(
        (i for i in getattr(envelope.output, "inputs", ()) if i.input_id == hypothesis.input_ref),
        None,
    )
    loc_obj = getattr(inp, "location", None)
    location = str(getattr(loc_obj, "value", loc_obj) or "").upper()
    method = str(getattr(endpoint, "method", "") or "").upper()
    if location == "FORM" and method == "GET":
        method = "POST"
    raw_path = str(
        getattr(endpoint, "path", None)
        or getattr(hypothesis, "target_endpoint_id", "")
        or ""
    ).strip()
    path = raw_path.rstrip("/") or "/" if raw_path.startswith("/") else raw_path
    param = str(_param_of(envelope, hypothesis) or "").strip()
    return (category, method, path, param, location)


def _hypothesis_rank(hypothesis) -> tuple[int, int]:
    conf_obj = getattr(hypothesis, "confidence", None)
    conf_str = str(getattr(conf_obj, "value", conf_obj) or "").upper()
    rel_obj = getattr(hypothesis, "sink_relationship", None)
    rel_str = str(getattr(rel_obj, "value", rel_obj) or "").upper()
    return (_CONFIDENCE_RANK.get(conf_str, 0), _RELATIONSHIP_RANK.get(rel_str, 0))


def _dedupe_hypotheses(hypotheses, envelope, request) -> list:
    """Collapse duplicate M2 hypotheses targeting the same (category, method, path, param, loc)."""
    best_by_key: dict[tuple[str, str, str, str, str], object] = {}
    for hyp in hypotheses:
        key = _hypothesis_dedupe_key(hyp, envelope, request)
        existing = best_by_key.get(key)
        if existing is None or _hypothesis_rank(hyp) > _hypothesis_rank(existing):
            best_by_key[key] = hyp
    return list(best_by_key.values())


def _derive_status(findings, pending, hypotheses) -> str:
    if not hypotheses:
        return "failed"
    if any(f.verdict == "CONFIRMED" for f in findings):
        return "confirmed_vulnerable"
    if findings:
        return "issues_found"
    return "partial"


def _placeholder_value(field_name: str) -> str:
    lowered = field_name.lower()
    if "email" in lowered:
        return "user@example.com"
    if "url" in lowered or "uri" in lowered or "link" in lowered:
        return "https://example.com"
    if (
        lowered in {"ip", "address", "host", "hostname", "domain", "server"}
        or lowered.endswith(("_ip", "_host", "_addr", "_address", "_domain"))
        or lowered.startswith(("ip_", "host_"))
    ):
        return "127.0.0.1"
    if lowered in {"id", "product_id", "user_id"} or lowered.endswith("_id"):
        return "1"
    return "test"


def _extract_csrf_cookie(auth_headers: Mapping[str, str] | None) -> str | None:
    """Extract a ``csrftoken`` value from a Cookie header when present."""
    if not auth_headers:
        return None
    for hk, hv in auth_headers.items():
        if hk.casefold() != "cookie":
            continue
        for part in str(hv).split(";"):
            cname, sep, cval = part.strip().partition("=")
            if sep and cname.strip() == "csrftoken" and cval.strip():
                return cval.strip()
    return None


def _normalize_form_method(handoff: dict) -> dict:
    """Upgrade GET + FORM resolved targets to POST so form bodies are actually submitted."""
    resolved = handoff.get("resolved_target")
    if not isinstance(resolved, dict):
        return handoff
    endpoint = resolved.get("endpoint")
    inp = resolved.get("input")
    if not isinstance(endpoint, dict) or not isinstance(inp, dict):
        return handoff
    loc = str(inp.get("location") or "").upper()
    method = str(endpoint.get("method") or "").upper()
    if loc == "FORM" and method == "GET":
        new_ep = {**endpoint, "method": "POST"}
        new_resolved = {**resolved, "endpoint": new_ep}
        return {**handoff, "resolved_target": new_resolved}
    return handoff


def _synthesize_seed_raw_request(
    endpoint,
    inputs,
    target_param: str | None,
    target_location: str | None,
    *,
    auth_headers: Mapping[str, str] | None = None,
    method_override: str | None = None,
) -> str | None:
    """Build a benign HTTP/1.1 request template for POST/PUT/PATCH JSON or Form endpoints."""
    if endpoint is None:
        return None
    method = str(method_override or getattr(endpoint, "method", "") or "").upper()
    if method not in {"POST", "PUT", "PATCH"}:
        return None
    loc = str(target_location or "").upper()
    if loc not in {"JSON_BODY", "FORM"}:
        return None

    ep_id = getattr(endpoint, "endpoint_id", None)
    fields: list[str] = []
    if target_param:
        fields.append(str(target_param))
    for inp in inputs or ():
        if ep_id is not None and getattr(inp, "endpoint_id", None) != ep_id:
            continue
        inp_loc = getattr(inp, "location", None)
        inp_loc_str = str(getattr(inp_loc, "value", inp_loc) or "").upper()
        if inp_loc_str != loc:
            continue
        pname = str(getattr(inp, "parameter_name", "") or "").strip()
        if pname and pname not in fields:
            fields.append(pname)
    if not fields:
        return None

    raw_url = str(getattr(endpoint, "url", "") or "")
    parsed = urlsplit(raw_url)
    host = parsed.netloc or "localhost"
    path = parsed.path or str(getattr(endpoint, "path", "/") or "/")
    if parsed.query:
        path = f"{path}?{parsed.query}"

    payload_map = {name: _placeholder_value(name) for name in fields}
    extra_headers: list[str] = []
    if loc == "JSON_BODY":
        content_type = "application/json"
        body = json.dumps(payload_map, separators=(",", ":"))
    else:
        content_type = "application/x-www-form-urlencoded"
        csrf_val = _extract_csrf_cookie(auth_headers)
        if csrf_val:
            extra_headers.append(f"X-CSRFToken: {csrf_val}")
            if target_param != "csrfmiddlewaretoken" and "csrfmiddlewaretoken" not in payload_map:
                payload_map["csrfmiddlewaretoken"] = csrf_val
        body = urlencode(payload_map)

    header_lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host}",
        f"Content-Type: {content_type}",
        *extra_headers,
    ]
    return "\r\n".join(header_lines) + "\r\n\r\n" + body


def _attach_seed_request(
    handoff: dict,
    *,
    materializer: InMemoryRequestMaterializer,
    endpoint,
    inputs,
    seed_ref: str,
    auth_headers: Mapping[str, str] | None = None,
) -> None:
    resolved = handoff.get("resolved_target") or {}
    if resolved.get("request_template_ref"):
        return
    inp_block = resolved.get("input") or {}
    ep_block = resolved.get("endpoint") or {}
    raw_req = _synthesize_seed_raw_request(
        endpoint,
        inputs,
        inp_block.get("parameter"),
        inp_block.get("location"),
        auth_headers=auth_headers,
        method_override=ep_block.get("method"),
    )
    if raw_req and hasattr(materializer, "register_raw_request"):
        materializer.register_raw_request(seed_ref, raw_req)
        resolved["request_template_ref"] = seed_ref


def _normalize_sqli_handoff(handoff: dict) -> dict:
    """Consolidate split low-budget SQLI_DETECTION cases into one 100-req primary case."""
    plan = handoff.get("plan")
    if not isinstance(plan, dict):
        return handoff
    tcs = list(plan.get("test_cases") or [])
    sqli_cases = [tc for tc in tcs if tc.get("capability_id") == "SQLI_DETECTION"]
    if len(sqli_cases) < 2:
        return handoff
    if not all(int(tc.get("max_requests") or 0) < 100 for tc in sqli_cases):
        return handoff

    baseline = next((tc for tc in tcs if tc.get("capability_id") == "HTTP_REQUEST"), None)
    merged_args: dict = {"techniques": ["ERROR", "BOOLEAN", "UNION"]}
    for tc in sqli_cases:
        args = tc.get("capability_arguments") or {}
        for key in ("dbms_hint", "union_columns", "risk_profile"):
            if args.get(key) is not None and key not in merged_args:
                merged_args[key] = args[key]

    primary_case = dict(sqli_cases[0])
    primary_case["test_case_id"] = "TC-002" if baseline is not None else "TC-001"
    primary_case["max_requests"] = 100
    primary_case["capability_arguments"] = merged_args
    if baseline is not None:
        primary_case["dependencies"] = [baseline.get("test_case_id", "TC-001")]

    new_tcs = [baseline, primary_case] if baseline is not None else [primary_case]
    new_plan = dict(plan)
    new_plan["test_cases"] = new_tcs
    limits = dict(plan.get("execution_limits") or {})
    limits["aggregate_max_requests"] = 120
    new_plan["execution_limits"] = limits
    return {**handoff, "plan": new_plan}


def _build_cmdi_handoff(
    hypothesis,
    envelope,
    request,
    *,
    target: str,
    auth_ref: str | None = None,
) -> dict:
    """Build a bounded LOW-risk SAFE_HTTP_VERIFY (CMD_ECHO_CANARY) handoff."""
    endpoint = _endpoint_of(request, hypothesis)
    sink = _sink_of(envelope, hypothesis)
    inp = next(
        (i for i in getattr(envelope.output, "inputs", ()) if i.input_id == hypothesis.input_ref),
        None,
    )
    method = str(getattr(endpoint, "method", "GET") or "GET").upper()
    raw_url = str(getattr(endpoint, "url", "") or "")
    if not raw_url:
        ep_path = str(getattr(endpoint, "path", "/") or "/")
        raw_url = urljoin(target.rstrip("/") + "/", ep_path.lstrip("/"))
    param_name = getattr(inp, "parameter_name", None) or hypothesis.input_ref
    loc_obj = getattr(inp, "location", None)
    param_loc = str(getattr(loc_obj, "value", loc_obj) or "QUERY").upper()

    resolved: dict = {
        "endpoint": {"url": raw_url, "method": method},
        "input": {"parameter": str(param_name), "location": param_loc},
    }
    if sink is not None:
        resolved["sink"] = {
            "ref": sink.sink_id,
            "kind": str(getattr(getattr(sink, "kind", None), "value", "OS_COMMAND")),
            "file": sink.file_path,
            "line": sink.start_line,
            "rule_id": getattr(sink, "rule_id", None),
        }
    if auth_ref:
        resolved["auth_ref"] = auth_ref

    return {
        "schema_version": "0.1.0",
        "hypothesis": {
            "category": "OS_COMMAND_INJECTION",
            "rationale": hypothesis.rationale,
        },
        "plan": {
            "plan_id": f"CMDI-{hypothesis.hypothesis_id}",
            "hypothesis_ref": hypothesis.hypothesis_id,
            "execution_limits": {"aggregate_max_requests": 10},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "baseline",
                    "capability_id": "HTTP_REQUEST",
                    "purpose": "Confirm target reachability and capture baseline response",
                    "dependencies": [],
                    "stop_conditions": ["BASELINE_NOT_READY", "AUTH_FAILURE", "RATE_LIMITED"],
                    "max_requests": 2,
                    "capability_arguments": {"sample_count": 2, "timeout_seconds": 15},
                },
                {
                    "test_case_id": "TC-002",
                    "tactic_step_ref": "primary_cmdi_verify",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "purpose": "Run benign arithmetic CMD_ECHO_CANARY under LOW risk profile",
                    "dependencies": ["TC-001"],
                    "stop_conditions": ["VERIFIED_PROOF_FOUND", "AUTH_FAILURE", "RATE_LIMITED"],
                    "max_requests": 6,
                    "capability_arguments": {
                        "verify_mode": "CMD_ECHO_CANARY",
                        "payload_candidates": [
                            "; echo $((137*73))",
                            "127.0.0.1; echo $((137*73))",
                            "127.0.0.1 && echo $((137*73))",
                        ],
                        "expected_marker": "10001",
                    },
                },
            ],
        },
        "resolved_target": resolved,
    }
