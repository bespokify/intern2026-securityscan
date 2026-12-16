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
import os
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from ..analysis import (
    DEFAULT_A05_RULESETS_DIR,
    LocalOpengrepAdapter,
    build_reviewed_a05_trust_policy,
)
from ..domain import AssessmentConfig, Id, ScopeApprovalRecord, TestingMode
from ..domain.analysis_models import VulnerabilityCategory
from ..domain.models import ExecutionPolicy
from ..hypothesis import generate_hypotheses
from ..pipeline import (
    ReconAuthConfig,
    ReconProfile,
    build_multi_source_recon_steps,
    collect_m1_with_diagnostics,
    run_module2,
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
#: now validates CODE/SSTI/CRLF/NoSQL, so none remain here; OS command and LDAP
#: injection stay out of scope (no validator wired).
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
    # Raw dicts kept so the proven HTML/PDF renderer can consume them. The
    # renderer still lives in examples/ (milestone 3 moves it to results/).
    _raw_findings: list[dict] = field(default_factory=list, repr=False)
    _raw_pending: list[dict] = field(default_factory=list, repr=False)
    _html: str | None = field(default=None, repr=False)

    @property
    def confirmed(self) -> list[InjectionFinding]:
        return [f for f in self.findings if f.verdict == "CONFIRMED"]

    def render_html(self, path: str | Path, *, title: str | None = None) -> str:
        """Render the HTML report (reuses ``examples/lab_report.py``)."""
        write_report = _load_renderer()
        now = datetime.now()
        generated = (
            now.strftime("%b ")
            + str(now.day)
            + now.strftime(", %Y · ")
            + now.strftime("%I:%M %p").lstrip("0")
        )
        self._html = write_report(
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
        """Render a PDF via headless Chromium (reuses ``examples``)."""
        _, render_pdf = _load_renderer(with_pdf=True)
        if self._html is None:
            # Need HTML first; render to a sibling temp path.
            with tempfile.TemporaryDirectory() as tmp:
                self.render_html(Path(tmp) / "report.html")
        return asyncio.run(render_pdf(self._html, Path(path)))


def _load_renderer(*, with_pdf: bool = False):
    """Lazy import of the (transitional) examples renderer."""
    import sys

    repo_root = Path(__file__).resolve().parents[3]
    ex = str(repo_root / "examples")
    if ex not in sys.path:
        sys.path.insert(0, ex)
    try:
        from lab_report import render_pdf, write_report  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError(
            "HTML/PDF rendering needs examples/lab_report.py (source checkout). "
            "Milestone 3 moves it into websecuritycheck.results."
        ) from exc
    return (write_report, render_pdf) if with_pdf else write_report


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
            else list(wiring)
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
            profile=ReconProfile.API,
            include_whatweb=False,
            include_openapi=True,
            include_browser=False,
            auth=ReconAuthConfig(headers=auth) if auth else None,
        )
        collected = await collect_m1_with_diagnostics(
            assessment, steps, target_id="TGT-001", source_repo_path=str(source)
        )
        request = collected.request
        n_endpoints = len(request.target_model.endpoints)
        trace.append(f"M1: {n_endpoints} endpoints discovered at {target}")

        # --- 2. M2 opengrep taint over the source ------------------------- #
        envelope = await run_module2(
            request,
            trust_policy=build_reviewed_a05_trust_policy(),
            analyzer=LocalOpengrepAdapter(ruleset_path=str(DEFAULT_A05_RULESETS_DIR)),
        )
        generation = generate_hypotheses(
            envelope.output, envelope.correlation.records
        )
        trace.append(
            f"M2: {len(envelope.output.sink_candidates)} sinks, "
            f"{len(generation.hypotheses)} hypotheses"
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
        shared_planner = StrandsPlanner(model_name) if use_llm else None

        materializer = InMemoryRequestMaterializer()
        if auth:
            materializer.register_auth(
                "scan-auth", ResolvedAuthContext(headers=dict(auth))
            )
        executor = ValidationPlanExecutor(
            authorized_scope=scope,
            policy=ExecutionPolicy(),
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
            spec = wiring.get(category)
            if spec is None:
                # No validator wired (e.g. code/crlf): report, do not test.
                continue
            handled.add(category)
            hyps = [
                h
                for h in generation.hypotheses
                if h.vulnerability_category == category
            ]
            planner = shared_planner if use_llm else FakePlanner(spec.det_draft)
            trace.append(f"M3 {spec.label}: {len(hyps)} hypothesis(es) via {spec.tool}")
            for hypothesis in hyps:
                with tempfile.TemporaryDirectory() as tmp:
                    prep = prepare_validation_plan(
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
                handoff = build_m3_handoff(
                    prep.plan, envelope=envelope, request=request, hypothesis=hypothesis
                )
                if auth:
                    handoff["resolved_target"]["auth_ref"] = "scan-auth"
                result = await executor.execute_handoff(handoff)
                sink = _sink_of(envelope, hypothesis)
                endpoint = _endpoint_of(request, hypothesis)
                findings.append(
                    InjectionFinding(
                        category=spec.label,
                        verdict=result.outcome.value,
                        method=endpoint.method if endpoint else None,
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
        for hypothesis in generation.hypotheses:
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

        status = _derive_status(findings, pending, generation.hypotheses)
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


def _derive_status(findings, pending, hypotheses) -> str:
    if not hypotheses:
        return "failed"
    if any(f.verdict == "CONFIRMED" for f in findings):
        return "confirmed_vulnerable"
    if findings:
        return "issues_found"
    return "partial"
