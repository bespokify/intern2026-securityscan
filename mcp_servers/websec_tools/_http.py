"""Shared bounded HTTP streaming and safe YAML loading helpers for Layer 6 tools."""

from __future__ import annotations

from typing import Any

import httpx
import yaml

from .errors import ToolError


async def read_bounded_stream(response: httpx.Response, max_bytes: int) -> tuple[bytes, bool]:
    """Read an already-opened streaming `httpx.Response` up to `max_bytes`."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    chunks: list[bytes] = []
    received = 0
    was_truncated = False
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        remaining = max_bytes - received
        if len(chunk) > remaining:
            if remaining > 0:
                chunks.append(chunk[:remaining])
                received += remaining
            was_truncated = True
            break
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks), was_truncated


class _NoAliasSafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects anchors/aliases and caps nesting depth."""

    _max_depth = 32

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._depth = 0

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise ToolError("E_PARSE", "YAML aliases are not allowed")
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise ToolError("E_PARSE", "YAML anchors are not allowed")
        if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
            self._depth += 1
            if self._depth > self._max_depth:
                raise yaml.YAMLError(f"YAML nesting depth exceeds {self._max_depth}")
            try:
                return super().compose_node(parent, index)
            finally:
                self._depth -= 1
        return super().compose_node(parent, index)


def safe_yaml_load_no_aliases(text: str, *, max_depth: int = 32) -> Any:
    """Parse YAML safely while rejecting anchors, aliases, and excessive nesting."""

    class _BoundedLoader(_NoAliasSafeLoader):
        _max_depth = max_depth

    try:
        return yaml.load(text, Loader=_BoundedLoader)
    except ToolError:
        raise
    except RecursionError as exc:
        yaml_err = yaml.YAMLError("YAML nesting depth exceeded recursion limit")
        yaml_err.__cause__ = exc
        raise ToolError("E_PARSE", "YAML document could not be parsed") from yaml_err
    except yaml.YAMLError as exc:
        raise ToolError("E_PARSE", "YAML document could not be parsed") from exc


__all__ = ["read_bounded_stream", "safe_yaml_load_no_aliases"]
