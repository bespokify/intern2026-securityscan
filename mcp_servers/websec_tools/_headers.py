"""Shared HTTP header validation helpers for Layer 6 recon tools."""

from __future__ import annotations

from collections.abc import Mapping

from .errors import ToolError


def validate_http_headers(
    headers: Mapping[str, str] | None,
    *,
    label: str = "headers",
) -> dict[str, str] | None:
    """Validate optional HTTP headers against CR/LF/NUL and malformed header names."""
    if headers is None:
        return None
    cleaned: dict[str, str] = {}
    for raw_name, raw_value in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise ToolError("E_INVALID_ARGUMENT", f"{label} must be string key-value pairs")
        name = raw_name.strip()
        if not name or any(
            ch.isspace() or ch == ":" or ord(ch) < 32 or ord(ch) == 127 for ch in name
        ):
            raise ToolError("E_INVALID_ARGUMENT", "invalid HTTP header name")
        if any(ch in {"\r", "\n", "\x00"} for ch in raw_value):
            raise ToolError("E_INVALID_ARGUMENT", "invalid HTTP header value")
        cleaned[name] = raw_value
    return cleaned or None


__all__ = ["validate_http_headers"]
