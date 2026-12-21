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
    """YAML SafeLoader that rejects anchors and aliases to prevent billion-laughs bombs."""

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise ToolError("E_PARSE", "YAML aliases are not allowed")
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise ToolError("E_PARSE", "YAML anchors are not allowed")
        return super().compose_node(parent, index)


def safe_yaml_load_no_aliases(text: str) -> Any:
    """Parse YAML safely while rejecting anchors and aliases."""
    try:
        return yaml.load(text, Loader=_NoAliasSafeLoader)
    except ToolError:
        raise
    except yaml.YAMLError as exc:
        raise ToolError("E_PARSE", "YAML document could not be parsed") from exc


__all__ = ["read_bounded_stream", "safe_yaml_load_no_aliases"]
