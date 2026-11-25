"""Shared scope, policy, timeout, and artifact helpers for Module 3 adapters."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from mcp_servers.websec_tools.errors import ToolError
from websecuritycheck.domain.enums import CapabilityType
from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.policy.scope_guard import in_scope

from .models import CapabilityExecutionStatus
from .resolvers import RequestMaterializerProtocol


def check_scope_and_policy(
    target_url: str,
    *,
    method: str | None = None,
    authorized_scope: Sequence[str] | None,
    policy: ExecutionPolicy | None,
    tool_ids: tuple[str, ...] = (),
    capability_type: CapabilityType | None = None,
) -> str | None:
    """Return an error code if scope, HTTP method, capability, or tool policy blocks execution."""

    if authorized_scope is not None:
        decision = in_scope(target_url, list(authorized_scope))
        if not decision.allowed:
            return "E_SCOPE"

    if policy is not None:
        if capability_type is not None and capability_type in policy.blocked_capabilities:
            return "E_SCOPE"
        if method is not None:
            allowed_methods = {m.upper() for m in policy.http_policy.allowed_methods}
            if method.upper() not in allowed_methods:
                return "E_INVALID_ARGUMENT"
        if tool_ids:
            if policy.allowed_tool_ids and not any(
                tid in policy.allowed_tool_ids for tid in tool_ids
            ):
                return "E_SCOPE"
            if any(tid in policy.blocked_tool_ids for tid in tool_ids):
                return "E_SCOPE"

    return None


def effective_timeout_seconds(requested: int | float, policy: ExecutionPolicy | None) -> float:
    """Clamp requested timeout against ExecutionPolicy.max_execution_seconds when present."""

    effective = float(requested)
    if policy is not None:
        effective = min(effective, float(policy.max_execution_seconds))
    return effective


def execution_status_for_tool_error(exc: ToolError) -> CapabilityExecutionStatus:
    """Map a Layer 6 ToolError to a Module 3 CapabilityExecutionStatus."""

    return (
        CapabilityExecutionStatus.TIMEOUT
        if exc.code == "E_TIMEOUT"
        else CapabilityExecutionStatus.FAILED
    )


def record_artifact_manifests(
    materializer: RequestMaterializerProtocol,
    manifests: Sequence[dict[str, Any]] | None,
    *,
    existing_refs: list[str] | None = None,
) -> list[str]:
    """Record Layer 6 artifact manifests into materializer and return deduplicated refs."""

    refs = list(existing_refs) if existing_refs is not None else []
    for manifest in manifests or ():
        ref = materializer.record_artifact(manifest)
        if ref not in refs:
            refs.append(ref)
    return refs
