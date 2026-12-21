"""Leaf helper resolving the trusted browser proxy configuration.

Shared by both ``recon.browser`` and ``validation.playwright_xss`` to eliminate
cross-package circular imports.
"""

from __future__ import annotations

import os
from urllib.parse import urlsplit

from .errors import ToolError
from .probes import _validate_target


def trusted_proxy() -> dict[str, str] | None:
    """Validate and return ``WEBSEC_ZAP_PROXY_URL`` in Playwright proxy format."""
    value = os.getenv("WEBSEC_ZAP_PROXY_URL", "").strip()
    if not value:
        return None
    try:
        _validate_target(value)
    except ToolError:
        raise ToolError("E_INVALID_ARGUMENT", "configured browser proxy URL is invalid") from None
    parsed = urlsplit(value)
    port = parsed.port
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
    ):
        raise ToolError("E_INVALID_ARGUMENT", "configured browser proxy URL is invalid")
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    server = f"{parsed.scheme.lower()}://{host}"
    if port is not None:
        server += f":{port}"
    return {"server": server}


__all__ = ["trusted_proxy"]
