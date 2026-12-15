"""Pluggable capability handler registry for Module 3 ValidationPlanExecutor."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

CapabilityHandler = Callable[[Any, dict[str, Any]], Awaitable[bool]]


class CapabilityRegistry:
    """Registry mapping Module 3 capability IDs to async execution handlers."""

    def __init__(self) -> None:
        self._handlers: dict[str, CapabilityHandler] = {}

    def register(
        self,
        capability_id: str,
        handler: CapabilityHandler,
        *,
        overwrite: bool = False,
    ) -> None:
        key = capability_id.strip().upper()
        if not key:
            raise ValueError("capability_id must be a non-empty string")
        if key in self._handlers and not overwrite:
            raise ValueError(f"capability {key!r} is already registered")
        self._handlers[key] = handler

    def get(self, capability_id: str) -> CapabilityHandler | None:
        return self._handlers.get(capability_id.strip().upper())

    def registered_capabilities(self) -> tuple[str, ...]:
        return tuple(sorted(self._handlers.keys()))

    def copy(self) -> CapabilityRegistry:
        clone = CapabilityRegistry()
        clone._handlers = dict(self._handlers)
        return clone


__all__ = ["CapabilityHandler", "CapabilityRegistry"]
