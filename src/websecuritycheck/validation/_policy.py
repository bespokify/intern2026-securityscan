"""Shared scope and execution-policy helpers for Module 3 validation adapters."""

from __future__ import annotations

from collections.abc import Sequence

from websecuritycheck.domain.models import ExecutionPolicy
from websecuritycheck.policy.scope_guard import in_scope


def check_scope_and_policy(
    target_url: str,
    *,
    method: str,
    authorized_scope: Sequence[str] | None,
    policy: ExecutionPolicy | None,
    tool_ids: tuple[str, ...],
) -> str | None:
    """Return an error code if target scope, method, or tool policy blocks execution."""

    if authorized_scope is not None:
        decision = in_scope(target_url, list(authorized_scope))
        if not decision.allowed:
            return "E_SCOPE"

    if policy is not None:
        allowed_methods = {m.upper() for m in policy.http_policy.allowed_methods}
        if method.upper() not in allowed_methods:
            return "E_INVALID_ARGUMENT"
        if policy.allowed_tool_ids and not any(tid in policy.allowed_tool_ids for tid in tool_ids):
            return "E_SCOPE"
        if any(tid in policy.blocked_tool_ids for tid in tool_ids):
            return "E_SCOPE"

    return None
