"""Unit tests for real LLM token metering and USD cost estimation."""

from __future__ import annotations

import asyncio
import sys
import types

import pytest

from websecuritycheck.results.render_injection_json import build_injection_json_payload
from websecuritycheck.vertical.injection import (
    InjectionReport,
    LlmUsageSummary,
    _MeteredPlanner,
    estimate_llm_cost_usd,
)


def test_estimate_llm_cost_usd_matches_models_and_cached_tokens() -> None:
    cost_mini, basis_mini = estimate_llm_cost_usd(
        "openai:gpt-4o-mini-2024-07-18",
        input_tokens=10_000,
        output_tokens=2_000,
        cached_input_tokens=4_000,
    )
    # 6k uncached @ $0.15/1M = 0.0009, 4k cached @ $0.075/1M = 0.0003, 2k out @ $0.60/1M = 0.0012
    assert cost_mini == pytest.approx(0.0024, abs=1e-6)
    assert basis_mini is not None and "gpt-4o-mini" in basis_mini

    cost_4o, basis_4o = estimate_llm_cost_usd("openai:gpt-4o", 20_000, 4_000)
    # 20k @ $2.50/1M = 0.05, 4k @ $10.00/1M = 0.04 => $0.09
    assert cost_4o == pytest.approx(0.09, abs=1e-6)
    assert basis_4o is not None and "gpt-4o (" in basis_4o

    det_cost, det_basis = estimate_llm_cost_usd("fake:deterministic", 0, 0)
    assert det_cost == 0.0
    assert det_basis == "deterministic ($0.00)"

    unknown_cost, unknown_basis = estimate_llm_cost_usd("bedrock:custom-unknown", 1000, 500)
    assert unknown_cost is None
    assert unknown_basis is None


def test_estimate_llm_cost_usd_supports_gpt5_and_gpt6_terra_pricing() -> None:
    cost_terra, basis_terra = estimate_llm_cost_usd(
        "openai:gpt-6.1-terra",
        input_tokens=10_000,
        output_tokens=2_000,
        cached_input_tokens=4_000,
    )
    # 6k uncached @ $1.00/1M = 0.006, 4k cached @ $0.05/1M = 0.0002, 2k out @ $5.00/1M = 0.01
    assert cost_terra == pytest.approx(0.0162, abs=1e-6)
    assert basis_terra is not None and "gpt-6.1-terra" in basis_terra

    cost_terra_dated, basis_terra_dated = estimate_llm_cost_usd(
        "openai:GPT-6.1-Terra-2026-10-26",
        input_tokens=10_000,
        output_tokens=2_000,
        cached_input_tokens=4_000,
    )
    assert cost_terra_dated == pytest.approx(0.0162, abs=1e-6)
    assert basis_terra_dated == basis_terra

    cost_54, basis_54 = estimate_llm_cost_usd("openai:gpt-5.4", 20_000, 4_000)
    # 20k @ $2.50/1M = 0.05, 4k @ $15.00/1M = 0.06 => $0.11
    assert cost_54 == pytest.approx(0.11, abs=1e-6)
    assert basis_54 is not None and "gpt-5.4" in basis_54

    cost_52, basis_52 = estimate_llm_cost_usd("openai:gpt-5.2", 20_000, 4_000)
    # 20k @ $1.75/1M = 0.035, 4k @ $14.00/1M = 0.056 => $0.091
    assert cost_52 == pytest.approx(0.091, abs=1e-6)
    assert basis_52 is not None and "gpt-5.2" in basis_52

    cost_5_mini, basis_5_mini = estimate_llm_cost_usd("openai:gpt-5-mini", 20_000, 4_000)
    # 20k @ $0.25/1M = 0.005, 4k @ $2.00/1M = 0.008 => $0.013 (must not match gpt-5)
    assert cost_5_mini == pytest.approx(0.013, abs=1e-6)
    assert basis_5_mini is not None and "gpt-5-mini" in basis_5_mini

    cost_5, basis_5 = estimate_llm_cost_usd("openai:gpt-5", 20_000, 4_000)
    # 20k @ $1.25/1M = 0.025, 4k @ $10.00/1M = 0.04 => $0.065
    assert cost_5 == pytest.approx(0.065, abs=1e-6)
    assert basis_5 is not None and "gpt-5 (" in basis_5


def test_estimate_llm_cost_usd_strips_whitespace_after_provider_colon() -> None:
    cost, basis = estimate_llm_cost_usd(
        "openai: gpt-6.1-terra",
        input_tokens=10_000,
        output_tokens=2_000,
        cached_input_tokens=4_000,
    )
    assert cost == pytest.approx(0.0162, abs=1e-6)
    assert basis is not None and "gpt-6.1-terra" in basis


def test_safe_prepare_validation_plan_isolates_unexpected_exception() -> None:
    from websecuritycheck.vertical.injection import _prepare_hypothesis_plan_safely

    def _boom():
        raise RuntimeError("boom")

    prep, err_status, err_reason = _prepare_hypothesis_plan_safely(_boom)
    assert prep is None
    assert err_status == "PLANNING_ERROR"
    assert err_reason is not None
    assert "RuntimeError" in err_reason
    assert "boom" in err_reason

    ok_prep, ok_status, ok_reason = _prepare_hypothesis_plan_safely(lambda: "ready-prep")
    assert ok_prep == "ready-prep"
    assert ok_status is None
    assert ok_reason is None


def test_metered_planner_tracks_fresh_non_openai_agents_across_calls() -> None:
    class _FakeMetrics:
        def __init__(self, usage: dict[str, int]) -> None:
            self.accumulated_usage = usage

    class _FakeAgent:
        def __init__(self, usage: dict[str, int]) -> None:
            self.event_loop_metrics = _FakeMetrics(usage)

    usages = [
        {"inputTokens": 1000, "outputTokens": 300, "totalTokens": 1300},
        {"inputTokens": 400, "outputTokens": 100, "totalTokens": 500},
    ]

    class _FreshAgentDelegate:
        def __init__(self) -> None:
            self._last_agent = None

        def plan(self, context, *, attempt=0, feedback=()):
            self._last_agent = _FakeAgent(usages.pop(0))
            return "draft-ok"

    metered = _MeteredPlanner(_FreshAgentDelegate(), model="bedrock:anthropic.claude")
    assert metered.plan(context=None) == "draft-ok"
    assert metered.plan(context=None) == "draft-ok"

    summary = metered.summary()
    assert summary.calls == 2
    assert summary.input_tokens == 1400
    assert summary.output_tokens == 400
    assert summary.total_tokens == 1800


def test_safe_prepare_validation_plan_redacts_and_bounds_exception_message() -> None:
    from websecuritycheck.vertical.injection import _prepare_hypothesis_plan_safely

    def _leaky_boom():
        raise RuntimeError("failed with Bearer super-secret-jwt-token " + ("x" * 400))

    prep, err_status, err_reason = _prepare_hypothesis_plan_safely(_leaky_boom)
    assert prep is None
    assert err_status == "PLANNING_ERROR"
    assert err_reason is not None
    assert "super-secret-jwt-token" not in err_reason
    assert "[REDACTED]" in err_reason
    assert len(err_reason) < 350


def test_metered_planner_captures_openai_parse_usage_and_restores_hook(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeDetails:
        cached_tokens = 250

    class _FakeUsage:
        prompt_tokens = 1200
        completion_tokens = 300
        total_tokens = 1500
        prompt_tokens_details = _FakeDetails()

    class _FakeResp:
        usage = _FakeUsage()

    class _FakeAsyncCompletions:
        async def parse(self, *args, **kwargs):
            return _FakeResp()

    orig_parse = _FakeAsyncCompletions.parse

    beta_cc_mod = types.ModuleType("openai.resources.beta.chat.completions")
    beta_cc_mod.AsyncCompletions = _FakeAsyncCompletions  # type: ignore[attr-defined]
    beta_chat_mod = types.ModuleType("openai.resources.beta.chat")
    beta_mod = types.ModuleType("openai.resources.beta")
    res_mod = types.ModuleType("openai.resources")
    openai_mod = types.ModuleType("openai")

    monkeypatch.setitem(sys.modules, "openai", openai_mod)
    monkeypatch.setitem(sys.modules, "openai.resources", res_mod)
    monkeypatch.setitem(sys.modules, "openai.resources.beta", beta_mod)
    monkeypatch.setitem(sys.modules, "openai.resources.beta.chat", beta_chat_mod)
    monkeypatch.setitem(sys.modules, "openai.resources.beta.chat.completions", beta_cc_mod)

    class _Delegate:
        def plan(self, context, *, attempt=0, feedback=()):
            asyncio.run(_FakeAsyncCompletions().parse())
            return "draft-ok"

    metered = _MeteredPlanner(_Delegate(), model="openai:gpt-4o")
    assert metered.plan(context=None) == "draft-ok"
    hooked_once = _FakeAsyncCompletions.parse
    assert getattr(hooked_once, "_wsc_metered_hook", False) is True
    assert metered.plan(context=None) == "draft-ok"
    # Idempotent hook: never double-wrapped across calls, and resets ContextVar.
    assert _FakeAsyncCompletions.parse is hooked_once
    assert _FakeAsyncCompletions.parse is not orig_parse
    # Unmetered call outside plan() does not leak into metered.summary().
    asyncio.run(_FakeAsyncCompletions().parse())

    summary = metered.summary()
    assert summary.calls == 2
    assert summary.input_tokens == 2400
    assert summary.output_tokens == 600
    assert summary.cached_input_tokens == 500
    assert summary.total_tokens == 3000
    assert summary.estimated_cost_usd is not None and summary.estimated_cost_usd > 0


def test_metered_planner_restores_hook_on_exception(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeAsyncCompletions:
        async def parse(self, *args, **kwargs):
            raise RuntimeError("upstream error")

    orig_parse = _FakeAsyncCompletions.parse
    beta_cc_mod = types.ModuleType("openai.resources.beta.chat.completions")
    beta_cc_mod.AsyncCompletions = _FakeAsyncCompletions  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "openai.resources.beta.chat.completions", beta_cc_mod)

    class _BoomDelegate:
        def plan(self, context, *, attempt=0, feedback=()):
            raise RuntimeError("boom")

    metered = _MeteredPlanner(_BoomDelegate(), model="openai:gpt-4o-mini")
    with pytest.raises(RuntimeError, match="boom"):
        metered.plan(context=None)

    assert getattr(_FakeAsyncCompletions.parse, "_wsc_metered_hook", False) is True
    assert _FakeAsyncCompletions.parse is not orig_parse
    assert metered.calls == 1


def test_render_injection_json_includes_llm_usage() -> None:
    usage = LlmUsageSummary(
        model="openai:gpt-4o",
        calls=4,
        input_tokens=8000,
        output_tokens=1200,
        cached_input_tokens=0,
        total_tokens=9200,
        estimated_cost_usd=0.032,
        pricing_basis="gpt-4o ($2.5/$10 per 1M)",
    )
    report = InjectionReport(
        status="confirmed_vulnerable",
        target="http://localhost:3000",
        use_llm=True,
        llm_usage=usage,
    )
    payload = build_injection_json_payload(report)
    assert payload["llm_usage"]["model"] == "openai:gpt-4o"
    assert payload["llm_usage"]["calls"] == 4
    assert payload["llm_usage"]["total_tokens"] == 9200
    assert payload["llm_usage"]["estimated_cost_usd"] == 0.032
