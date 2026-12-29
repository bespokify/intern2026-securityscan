"""`"provider:model-id"` -> a Strands model object.

The one translation point between `config.Settings` and Strands, and the
reason `config.py` can stay free of any agent-framework import. A developer
configures a string; exactly one function in the package knows what to do
with it.

    "openai:gpt-4o-mini"   -> OpenAIModel
    "bedrock:anthropic..." -> BedrockModel
    "anthropic.claude-..." -> BedrockModel, because a bare id is a Bedrock id
"""

from __future__ import annotations

import os

from strands.models import BedrockModel
from strands.models.model import Model

#: Environment variable each provider reads when no key is passed in.
API_KEY_VARS = {"openai": "OPENAI_API_KEY"}

#: OpenAI reasoning / next-gen model prefixes that reject explicit `temperature`.
_NO_TEMPERATURE_PREFIXES: tuple[str, ...] = ("o1", "o3", "o4", "gpt-5", "gpt-6")


def _supports_temperature(model_id: str) -> bool:
    """Return False for OpenAI model families that reject custom `temperature`."""
    norm = model_id.strip().lower()
    for prefix in _NO_TEMPERATURE_PREFIXES:
        if norm == prefix or norm.startswith((f"{prefix}-", f"{prefix}.")):
            return False
    return True


def _build_openai_params(
    model_id: str,
    *,
    temperature: float,
    reasoning_effort: str | None = None,
) -> dict[str, object]:
    """Build OpenAI request params compatible with both legacy and reasoning models."""
    params: dict[str, object] = {}
    if _supports_temperature(model_id):
        params["temperature"] = temperature
    if reasoning_effort is not None:
        params["reasoning_effort"] = reasoning_effort
    return params


def split_model(model: str) -> tuple[str, str]:
    """`"openai:gpt-4o-mini"` -> `("openai", "gpt-4o-mini")`.

    A string with no known prefix keeps its colons and is treated as a
    Bedrock model id, which is how Strands reads a bare id - `bedrock` is
    the default rather than an error, so an AWS user configures nothing.
    """
    provider, _, model_id = model.partition(":")
    if model_id and provider in {"openai", "bedrock"}:
        return provider, model_id
    return "bedrock", model


def build_model(
    model: str,
    *,
    api_key: str | None = None,
    temperature: float = 0.0,
    reasoning_effort: str | None = None,
) -> Model:
    """Resolve the configured string into something `Agent(model=...)` takes."""
    provider, model_id = split_model(model)

    if provider == "openai":
        key = api_key or os.environ.get(API_KEY_VARS["openai"])
        if not key:
            raise ValueError(
                "no OpenAI API key: set OPENAI_API_KEY in the environment (a .env file "
                "is read by examples/run_check.py) or pass Settings(api_key=...)"
            )
        # Imported here, not at module top, so the OpenAI SDK is an optional
        # extra: a Bedrock user never pays for it, and the whole package still
        # imports without it. `pip install websecuritycheck[openai]`.
        try:
            from strands.models.openai import OpenAIModel
        except ImportError as exc:
            raise ImportError(
                "the OpenAI provider needs the 'openai' extra: "
                "pip install websecuritycheck[openai]"
            ) from exc
        return OpenAIModel(
            client_args={"api_key": key},
            model_id=model_id,
            params=_build_openai_params(
                model_id,
                temperature=temperature,
                reasoning_effort=reasoning_effort,
            ),
        )

    return BedrockModel(model_id=model_id, temperature=temperature)
