"""Tests for centralized policy.redaction helpers."""

from __future__ import annotations

from websecuritycheck.policy.redaction import (
    redact_headers,
    redact_json,
    redact_text,
    redact_url,
)


def test_redact_text_scrubs_tokens_jwts_userinfo_and_truncates():
    raw = (
        "Authorization: Bearer abc.def.ghi "
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig12345 "
        "https://alice:s3cr3t@example.com/api?api_key=mysecret123"
    )
    cleaned = redact_text(raw, max_chars=200)
    assert "abc.def.ghi" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "alice:s3cr3t" not in cleaned
    assert "mysecret123" not in cleaned
    assert "Bearer [REDACTED]" in cleaned
    assert "[REDACTED_JWT]" in cleaned
    assert "https://[REDACTED]@example.com" in cleaned
    assert "api_key=[REDACTED]" in cleaned

    truncated = redact_text("a" * 50, max_chars=10)
    assert truncated == "a" * 10 + "...[truncated]"


def test_redact_headers_hides_sensitive_headers_and_scrubs_values():
    headers = {
        "Authorization": "Bearer super-secret-token",
        "Cookie": "sessionid=xyz987",
        "X-Custom-Token": "tok-123",
        "X-Trace": "user=https://bob:pw@host.test/p",
    }
    cleaned = redact_headers(headers)
    assert cleaned["Authorization"] == "[REDACTED]"
    assert cleaned["Cookie"] == "[REDACTED]"
    assert cleaned["X-Custom-Token"] == "[REDACTED]"
    assert "bob:pw" not in cleaned["X-Trace"]
    assert "[REDACTED]@host.test" in cleaned["X-Trace"]


def test_redact_url_removes_userinfo_and_sensitive_query_params():
    url = "https://user:pass@app.test/login?token=abc123&page=2&api_key=k999"
    cleaned = redact_url(url)
    assert "user:pass" not in cleaned
    assert "abc123" not in cleaned
    assert "k999" not in cleaned
    assert "page=2" in cleaned
    assert "token=[REDACTED]" in cleaned
    assert "api_key=[REDACTED]" in cleaned


def test_redact_json_recursively_masks_sensitive_keys():
    payload = {
        "user": "alice",
        "password": "my-password",
        "nested": {
            "access_token": "tok-abc",
            "safe": "hello",
            "items": [{"client_secret": "sec-1"}, "Bearer rawtoken123"],
        },
    }
    cleaned = redact_json(payload)
    assert cleaned["user"] == "alice"
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"]["access_token"] == "[REDACTED]"
    assert cleaned["nested"]["safe"] == "hello"
    assert cleaned["nested"]["items"][0]["client_secret"] == "[REDACTED]"
    assert "rawtoken123" not in cleaned["nested"]["items"][1]


def test_redact_masks_django_x_csrftoken_header_without_hyphen() -> None:
    from mcp_servers.websec_tools.validation._common import redact_sensitive_text
    from websecuritycheck.policy.redaction import (
        SENSITIVE_HEADER_NAMES,
        redact_headers,
        redact_text,
    )

    assert "x-csrftoken" in SENSITIVE_HEADER_NAMES

    raw_hdrs = "X-CSRFToken: tok_secret_123\nHost: app.local"
    cleaned = redact_text(raw_hdrs)
    assert "tok_secret_123" not in cleaned
    assert "X-CSRFToken: [REDACTED]" in cleaned

    hdr_map = redact_headers({"X-CSRFToken": "tok_secret_123", "Accept": "text/html"})
    assert hdr_map["X-CSRFToken"] == "[REDACTED]"
    assert hdr_map["Accept"] == "text/html"

    mcp_plain = redact_sensitive_text("X-CSRFToken: tok_secret_123\nHost: app.local")
    assert "tok_secret_123" not in mcp_plain
    assert "X-CSRFToken: [REDACTED]" in mcp_plain

    mcp_json = redact_sensitive_text('{"header": "X-CSRFToken: tok_secret_123"}')
    assert "tok_secret_123" not in mcp_json

    sdk_json = redact_text('{"X-CSRFToken": "tok_secret_123", "X-XSRF-TOKEN": "xsrf_secret_456"}')
    assert "tok_secret_123" not in sdk_json
    assert "xsrf_secret_456" not in sdk_json
