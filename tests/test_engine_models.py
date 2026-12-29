"""Unit tests for OpenAI model parameter compatibility in engine.models."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from websecuritycheck.engine.models import (
    _build_openai_params,
    _supports_temperature,
    build_model,
)


def test_supports_temperature_distinguishes_legacy_and_reasoning_models() -> None:
    assert _supports_temperature("gpt-4o") is True
    assert _supports_temperature("gpt-4o-mini") is True
    assert _supports_temperature("gpt-4.1") is True
    assert _supports_temperature("gpt-4.1-mini") is True

    for model_id in (
        "gpt-6.1-terra",
        "GPT-6.1-Terra",
        "gpt-6.1-terra-2026-10-26",
        "gpt-5",
        "gpt-5-mini",
        "gpt-5.2",
        "gpt-5.4",
        "o1",
        "o3-mini",
        "o4-mini",
    ):
        assert _supports_temperature(model_id) is False, f"Expected False for {model_id}"


def test_build_openai_params_omits_temperature_for_gpt5_gpt6_and_o_series() -> None:
    assert _build_openai_params("gpt-4.1", temperature=0.0) == {"temperature": 0.0}
    assert _build_openai_params("gpt-6.1-terra", temperature=0.0) == {}
    assert _build_openai_params("gpt-5.2", temperature=0.2) == {}
    assert _build_openai_params("o4-mini", temperature=0.0) == {}
    assert _build_openai_params(
        "gpt-6.1-terra", temperature=0.0, reasoning_effort="none"
    ) == {"reasoning_effort": "none"}


def test_build_model_passes_filtered_params_to_openai_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[dict[str, Any]] = []

    class _FakeOpenAIModel:
        def __init__(self, **kwargs: Any) -> None:
            captured.append(kwargs)

    fake_openai_mod = types.ModuleType("strands.models.openai")
    fake_openai_mod.OpenAIModel = _FakeOpenAIModel  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "strands.models.openai", fake_openai_mod)

    build_model("openai:gpt-6.1-terra", api_key="sk-test", temperature=0.0)
    assert captured[-1]["model_id"] == "gpt-6.1-terra"
    assert "temperature" not in captured[-1]["params"]

    build_model("openai:gpt-4.1", api_key="sk-test", temperature=0.0)
    assert captured[-1]["model_id"] == "gpt-4.1"
    assert captured[-1]["params"] == {"temperature": 0.0}
