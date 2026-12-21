"""Per-category wiring for the injection vertical: author + safety policy +
deterministic plan draft + which validator confirms it.

    SQL_INJECTION -> sqlmap        (white-box injection hints from the sink)
    XSS           -> dalfox        (no hints needed)

TRANSITIONAL (milestone 2, ``feat/wrap-deterministic-planner``)
---------------------------------------------------------------
The tactic *documents* and deterministic *plan drafts* below are still
imported from the **test suite** (``tests/test_tactic_planning/_factories``).
That is the one coupling an installed package cannot keep: ``default_lab_wiring``
only works from a source checkout. It is isolated here, behind one function, so
the rest of the vertical is already clean product code. Milestone 2 ports these
fixtures into ``src/`` (loading ``tactics/*.yaml``) and deletes the fallback.

Until then, a caller who installed the wheel must pass their own ``wiring=`` to
``InjectionScanner.scan`` instead of relying on the lab default.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from ..domain.analysis_models import VulnerabilityCategory
from ..tactic_planning.contracts import SQLiSafetyPolicy
from ..tactic_planning.stage_a import FakeTacticAuthor
from ..tactic_planning.stage_b import TestPlanDraft

_REPO_ROOT = Path(__file__).resolve().parents[3]


@dataclass(frozen=True)
class CategorySpec:
    """Everything M3 needs to plan + validate one vulnerability category."""

    category: VulnerabilityCategory
    label: str
    tool: str
    author: object  # TacticAuthor
    policy: object  # category safety policy
    det_draft: TestPlanDraft
    wstg_dir: Path


def _import_lab_factories():
    """Import the lab's tactic fixtures from ``tests/`` without mutating sys.path permanently.

    Raises a clear error if the test suite is not on disk (installed wheel),
    pointing the caller at the ``wiring=`` escape hatch.
    """
    added: list[str] = []
    for extra in (_REPO_ROOT / "tests", _REPO_ROOT / "tests" / "test_tactic_planning"):
        p = str(extra)
        if extra.is_dir() and p not in sys.path:
            sys.path.insert(0, p)
            added.append(p)
    try:
        from test_tactic_planning._factories import (  # type: ignore
            WSTG_DIR,
            enabled_safe_http_policy,
            enabled_xss_policy,
            reference_tactic_document,
            safe_http_tactic_document,
            valid_plan_draft,
            valid_safe_http_plan_draft,
            xss_tactic_document,
        )
    except ImportError as exc:  # pragma: no cover - installed-wheel path
        raise RuntimeError(
            "default_lab_wiring needs the test fixtures under "
            "tests/test_tactic_planning (source checkout only). Install from a "
            "checkout, or pass InjectionScanner.scan(..., wiring=<your specs>). "
            "Milestone 2 removes this coupling."
        ) from exc
    finally:
        for p in added:
            if p in sys.path:
                sys.path.remove(p)
    return (
        WSTG_DIR,
        enabled_safe_http_policy,
        enabled_xss_policy,
        reference_tactic_document,
        safe_http_tactic_document,
        valid_plan_draft,
        valid_safe_http_plan_draft,
        xss_tactic_document,
    )


def default_lab_wiring() -> dict[VulnerabilityCategory, CategorySpec]:
    """The SQLi + XSS wiring proven against the A05 labs.

    Mirrors ``examples/run_lab_e2e.py::_categories`` exactly, so the wrapped
    scanner reproduces the same live verdicts.
    """
    (
        wstg_dir,
        enabled_safe_http_policy,
        enabled_xss_policy,
        reference_tactic_document,
        safe_http_tactic_document,
        valid_plan_draft,
        valid_safe_http_plan_draft,
        xss_tactic_document,
    ) = _import_lab_factories()

    wiring = {
        VulnerabilityCategory.SQL_INJECTION: CategorySpec(
            category=VulnerabilityCategory.SQL_INJECTION,
            label="SQL Injection",
            tool="sqlmap",
            author=FakeTacticAuthor(reference_tactic_document()),
            policy=SQLiSafetyPolicy(enabled=True),
            det_draft=valid_plan_draft(),
            wstg_dir=Path(wstg_dir),
        ),
        VulnerabilityCategory.XSS: CategorySpec(
            category=VulnerabilityCategory.XSS,
            label="XSS",
            tool="dalfox",
            author=FakeTacticAuthor(xss_tactic_document()),
            policy=enabled_xss_policy(),
            det_draft=_deterministic_xss_draft(),
            wstg_dir=Path(wstg_dir),
        ),
    }
    # SAFE_HTTP_VERIFY vertical: code owns the probe payloads, so the
    # deterministic planner is faithful and no LLM/external tool is needed.
    for category, label in (
        (VulnerabilityCategory.CODE_INJECTION, "Code Injection"),
        (VulnerabilityCategory.SSTI, "SSTI"),
        (VulnerabilityCategory.CRLF_INJECTION, "CRLF Injection"),
        (VulnerabilityCategory.NOSQL_INJECTION, "NoSQL Injection"),
    ):
        wiring[category] = CategorySpec(
            category=category,
            label=label,
            tool="safe-http-verify",
            author=FakeTacticAuthor(safe_http_tactic_document(category)),
            policy=enabled_safe_http_policy(),
            det_draft=valid_safe_http_plan_draft(category),
            wstg_dir=Path(wstg_dir),
        )
    return wiring


def _deterministic_xss_draft() -> TestPlanDraft:
    """A clean baseline + XSS_DETECTION plan (HTTP-only, no browser step).

    Ported verbatim from ``examples/run_lab_e2e.py`` so the deterministic path
    needs no LLM for XSS.
    """
    from ..tactic_planning.stage_b import StopCondition, TestCaseDraft

    return TestPlanDraft(
        test_cases=[
            TestCaseDraft(
                tactic_step_ref="baseline",
                capability_id="HTTP_REQUEST",
                purpose="Establish a reproducible baseline and check CSP/stability.",
                sample_count=2,
                max_requests=2,
                timeout_seconds=15,
                stop_conditions=[
                    StopCondition.BASELINE_NOT_READY,
                    StopCondition.AUTH_FAILURE,
                ],
            ),
            TestCaseDraft(
                tactic_step_ref="primary_http_xss_detection",
                capability_id="XSS_DETECTION",
                purpose="Dalfox-backed reflection and context detection.",
                depends_on=[0],
                max_requests=150,
                timeout_seconds=120,
                evidence_requirements=[
                    "unencoded reflection of the canary in an executable HTML context"
                ],
                stop_conditions=[
                    StopCondition.TARGET_UNSTABLE,
                    StopCondition.RATE_LIMITED,
                ],
            ),
        ],
        expected_terminal_outcomes=["CONFIRMED", "NOT_CONFIRMED", "INCONCLUSIVE"],
        limitations=["HTTP-only reflected XSS; browser DOM verification omitted here."],
    )
