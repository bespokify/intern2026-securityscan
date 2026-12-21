"""Passive, MCP-independent network probes for the Layer 6 server."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import math
import re
import socket
import ssl
from datetime import UTC, datetime
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from pydantic import BaseModel, ConfigDict, Field

from websecuritycheck.policy.redaction import (
    is_sensitive_key,
    redact_json,
    redact_text,
    redact_url,
)

from ._headers import validate_http_headers
from ._http import read_bounded_stream
from ._params import MAX_JSON_DEPTH, body_parameter_names, json_field_names
from ._urls import same_origin as is_same_origin
from .errors import ToolError, envelope, safe_message

TIMEOUT_SECONDS = 10.0
MAX_REDIRECTS = 5
MAX_HEADERS = 60
MAX_COOKIES = 40
MAX_VALUE_LENGTH = 2048
MAX_PROBE_BODY_BYTES = 1 * 1024 * 1024
MAX_SANS = 20
TEST_ORIGIN = "https://websecuritycheck.invalid"
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
)
SENSITIVE_HEADERS = frozenset({"set-cookie", "authorization", "proxy-authorization", "x-api-key"})
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class RedirectHop(BaseModel):
    from_url: str = Field(alias="from")
    to_url: str = Field(alias="to")
    status: int

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class ResponseHeadersResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    final_url: str
    status: int
    http_version: str
    redirects: list[RedirectHop]
    headers: dict[str, str]
    redacted_headers: list[str]
    security_headers_present: list[str]
    security_headers_missing: list[str]


class HTTPProbeResult(BaseModel):
    """Bounded, redacted HTTP exchange suitable for later evidence processing."""

    model_config = ConfigDict(extra="forbid")

    target: str
    method: str
    final_url: str
    status: int
    http_version: str
    redirects: list[RedirectHop]
    request_headers: dict[str, str]
    response_headers: dict[str, str]
    request_content_type: str | None = None
    response_content_type: str | None = None
    request_parameter_names: list[str] = Field(default_factory=list)
    response_body_size: int = Field(ge=0)
    response_body_text: str | None = None
    body_truncated: bool = False
    redacted_headers: list[str] = Field(default_factory=list)
    artifact_manifests: list[dict[str, Any]] = Field(default_factory=list)


def _redact_request_headers(headers: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    output: dict[str, str] = {}
    redacted: list[str] = []
    for name, value in headers.items():
        normalized = name.lower()
        if normalized in SENSITIVE_HEADERS or is_sensitive_key(normalized):
            output[normalized] = "<redacted>"
            redacted.append(normalized)
        else:
            capped, _ = _cap(value)
            output[normalized] = redact_text(capped, max_chars=MAX_VALUE_LENGTH)
    return output, sorted(set(redacted))


def _header_value(headers: dict[str, str], name: str) -> str | None:
    """Read caller-provided headers case-insensitively."""

    wanted = name.casefold()
    for key, value in headers.items():
        if key.casefold() == wanted:
            return value
    return None


def _json_field_names(value: Any, prefix: str = "", depth: int = 0) -> list[str]:
    return json_field_names(
        value, prefix, depth, max_depth=MAX_JSON_DEPTH, max_length=MAX_VALUE_LENGTH
    )


def _body_parameter_names(body: str | bytes | None, content_type: str | None) -> list[str]:
    return body_parameter_names(
        body, content_type, max_depth=MAX_JSON_DEPTH, max_length=MAX_VALUE_LENGTH
    )


def _redact_body_value(value: Any) -> Any:
    return redact_json(value, max_str_chars=MAX_VALUE_LENGTH)


def _redact_body_text(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return redact_text(value, max_chars=MAX_VALUE_LENGTH)
    return json.dumps(
        redact_json(parsed, max_str_chars=MAX_VALUE_LENGTH),
        sort_keys=True,
        separators=(",", ":"),
    )


class CookieMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    value_length: int = Field(ge=0)
    secure: bool
    httponly: bool
    samesite: str | None = None
    domain: str | None = None
    path: str | None = None
    expires: str | None = None


class CookieResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    final_url: str
    status: int
    redirects: list[RedirectHop]
    cookies: list[CookieMetadata]


class TLSInfoResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str
    port: int = Field(ge=1, le=65535)
    protocol: str | None = None
    cipher: str | None = None
    chain_valid: bool
    issuer: str
    subject: str
    not_before: datetime
    not_after: datetime
    days_to_expiry: int
    sans: list[str]


class CORSExchange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: int
    headers: dict[str, str]
    redirects: list[RedirectHop]


class CORSPolicyResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    origin_tested: str
    simple: CORSExchange
    preflight: CORSExchange
    allow_origin: str | None = None
    allow_credentials: bool
    origin_reflected: bool
    wildcard_origin: bool
    vary_includes_origin: bool


ProbeError = ToolError


def _validate_target(target: str) -> None:
    if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in target):
        raise ProbeError("E_INVALID_TARGET", "target must be an absolute HTTP(S) URL")
    try:
        parsed = urlsplit(target)
        username = parsed.username
        password = parsed.password
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError):
        raise ProbeError("E_INVALID_TARGET", "target is not a valid URL") from None
    if (
        parsed.scheme not in {"http", "https"}
        or not hostname
        or username is not None
        or password is not None
        or "@" in parsed.netloc
        or "\\" in parsed.netloc
        or "%" in parsed.netloc
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ProbeError("E_INVALID_TARGET", "target must be an absolute HTTP(S) URL")
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii").rstrip(".")
    except UnicodeError:
        raise ProbeError("E_INVALID_TARGET", "target hostname is invalid") from None
    try:
        ipaddress.ip_address(ascii_hostname)
    except ValueError:
        if not _HOSTNAME_RE.fullmatch(ascii_hostname):
            raise ProbeError("E_INVALID_TARGET", "target hostname is invalid") from None


def _cap(value: str | None) -> tuple[str, bool]:
    value = value or ""
    if len(value) <= MAX_VALUE_LENGTH:
        return value, False
    return value[:MAX_VALUE_LENGTH], True


def _header_map(response: httpx.Response) -> tuple[dict[str, str], bool]:
    output: dict[str, str] = {}
    truncated = len(response.headers) > MAX_HEADERS
    items = list(response.headers.items())
    security_names = {name for name, _value in items if name.lower() in SECURITY_HEADERS}
    prioritized = [item for item in items if item[0].lower() in security_names]
    prioritized.extend(item for item in items if item[0].lower() not in security_names)
    for name, value in prioritized[:MAX_HEADERS]:
        normalized = name.lower()
        if normalized in SENSITIVE_HEADERS or is_sensitive_key(normalized):
            output[normalized] = "<redacted>"
            continue
        capped, was_truncated = _cap(value)
        output[normalized] = redact_text(capped, max_chars=MAX_VALUE_LENGTH)
        truncated = truncated or was_truncated
    return output, truncated


def _redact_redirects(redirects: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "from": redact_url(str(hop["from"])),
            "to": redact_url(str(hop["to"])),
            "status": hop["status"],
        }
        for hop in redirects
    ]


async def _fetch_bounded(
    client: httpx.AsyncClient,
    target: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
    *,
    max_bytes: int | None = None,
) -> tuple[int, str, str, httpx.Headers, bytes, bool, list[dict[str, Any]]]:
    _validate_target(target)
    current = target
    current_method = method
    current_body = body
    chain: list[dict[str, Any]] = []
    for _ in range(MAX_REDIRECTS + 1):
        try:
            async with client.stream(
                current_method,
                current,
                headers=headers or {},
                content=current_body,
                follow_redirects=False,
            ) as response:
                status_code = response.status_code
                http_version = response.http_version
                final_url = str(response.url)
                resp_headers = httpx.Headers(response.headers)
                location = resp_headers.get("location")
                is_redirect = status_code in {301, 302, 303, 307, 308} and bool(location)
                if not is_redirect:
                    if max_bytes is not None:
                        body_bytes, body_truncated = await read_bounded_stream(response, max_bytes)
                    else:
                        body_bytes, body_truncated = b"", False
                    return (
                        status_code,
                        http_version,
                        final_url,
                        resp_headers,
                        body_bytes,
                        body_truncated,
                        chain,
                    )
        except httpx.TimeoutException as exc:
            raise ProbeError(
                "E_TIMEOUT", f"request timed out after {TIMEOUT_SECONDS:.1f}s"
            ) from exc
        except httpx.InvalidURL as exc:
            raise ProbeError("E_INVALID_TARGET", "target URL is invalid") from exc
        except httpx.ConnectError as exc:
            raise ProbeError("E_CONNECT", "connection failed") from exc
        except httpx.HTTPError as exc:
            raise ProbeError("E_HTTP", "HTTP transport failed") from exc

        if len(chain) >= MAX_REDIRECTS:
            raise ProbeError("E_REDIRECT_LOOP", f"more than {MAX_REDIRECTS} redirects")
        next_target = urljoin(current, location or "")
        _validate_target(next_target)
        current_parts = urlsplit(current)
        next_parts = urlsplit(next_target)
        if current_parts.scheme == "https" and next_parts.scheme == "http":
            raise ProbeError("E_SCOPE", "redirect would downgrade HTTPS to HTTP")
        if not is_same_origin(current, next_target):
            raise ProbeError("E_SCOPE", "redirect destination is outside the initial origin")
        chain.append({"from": current, "to": next_target, "status": status_code})
        current = next_target
        if status_code == 303 or (status_code in {301, 302} and current_method == "POST"):
            current_method = "GET"
            current_body = None
    raise ProbeError("E_REDIRECT_LOOP", f"more than {MAX_REDIRECTS} redirects")


async def _fetch(
    client: httpx.AsyncClient,
    target: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
) -> tuple[httpx.Response, list[dict[str, Any]]]:
    status_code, http_version, final_url, resp_headers, body_bytes, _truncated, chain = (
        await _fetch_bounded(
            client,
            target,
            method=method,
            headers=headers,
            body=body,
            max_bytes=MAX_PROBE_BODY_BYTES,
        )
    )
    response = httpx.Response(
        status_code=status_code,
        headers=resp_headers,
        content=body_bytes,
        request=httpx.Request(method, final_url),
        extensions={"http_version": http_version.encode("ascii", errors="ignore")},
    )
    return response, chain


def _client_or_default(client: httpx.AsyncClient | None) -> tuple[httpx.AsyncClient, bool]:
    if client is not None:
        return client, False
    return httpx.AsyncClient(follow_redirects=False, timeout=TIMEOUT_SECONDS), True


async def get_response_headers(
    target: str, client: httpx.AsyncClient | None = None
) -> dict[str, Any]:
    http, owned = _client_or_default(client)
    try:
        response, redirects = await _fetch(http, target)
        headers, truncated = _header_map(response)
        present = [name for name in SECURITY_HEADERS if name in headers]
        missing = [name for name in SECURITY_HEADERS if name not in headers]
        final_url = redact_url(str(response.url))
        summary = (
            f"{response.status_code} {response.http_version} on {final_url} — "
            f"{len(headers)} headers"
        )
        result = ResponseHeadersResult(
            final_url=final_url,
            status=response.status_code,
            http_version=response.http_version,
            redirects=_redact_redirects(redirects),
            headers=headers,
            redacted_headers=sorted(name for name in SENSITIVE_HEADERS if name in response.headers),
            security_headers_present=present,
            security_headers_missing=missing,
        )
        return envelope(
            summary,
            result.model_dump(mode="json", by_alias=True),
            truncated,
        )
    finally:
        if owned:
            await http.aclose()


async def probe_http(
    target: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    client: httpx.AsyncClient | None = None,
    max_bytes: int | None = None,
) -> dict[str, Any]:
    """Collect one bounded, redacted HTTP exchange for Module 1."""
    method = method.upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
        raise ProbeError("E_INVALID_ARGUMENT", "HTTP method is not allowed")
    effective_max_bytes = (
        MAX_PROBE_BODY_BYTES
        if max_bytes is None
        else max(1, min(MAX_PROBE_BODY_BYTES, int(max_bytes)))
    )
    validated_headers = validate_http_headers(headers, label="request headers") or {}
    http, owned = _client_or_default(client)
    try:
        (
            status_code,
            http_version,
            final_url,
            raw_resp_headers,
            body_bytes,
            stream_truncated,
            redirects,
        ) = await _fetch_bounded(
            http,
            target,
            method=method,
            headers=validated_headers,
            body=body,
            max_bytes=effective_max_bytes,
        )
        dummy_resp = httpx.Response(status_code=status_code, headers=raw_resp_headers)
        response_headers, header_truncated = _header_map(dummy_resp)
        request_headers, redacted = _redact_request_headers(validated_headers)
        content_type = raw_resp_headers.get("content-type")
        bounded = body_bytes[: min(MAX_VALUE_LENGTH, effective_max_bytes)]
        body_text = (
            _redact_body_text(bounded.decode("utf-8", errors="replace")) if bounded else None
        )
        request_content_type = _header_value(validated_headers, "content-type")
        safe_target = redact_url(target)
        safe_final_url = redact_url(final_url)
        safe_redirects = _redact_redirects(redirects)
        result = HTTPProbeResult(
            target=safe_target,
            method=method,
            final_url=safe_final_url,
            status=status_code,
            http_version=http_version,
            redirects=safe_redirects,
            request_headers=request_headers,
            response_headers=response_headers,
            request_content_type=request_content_type,
            response_content_type=content_type,
            request_parameter_names=_body_parameter_names(body, request_content_type),
            response_body_size=len(body_bytes),
            response_body_text=body_text,
            body_truncated=stream_truncated or len(body_bytes) > len(bounded),
            redacted_headers=redacted
            + [name for name in SENSITIVE_HEADERS if name in raw_resp_headers],
        )
        exchange = json.dumps(result.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        artifact_ref = f"http-exchange-{hashlib.sha256(exchange.encode()).hexdigest()[:16]}"
        result.artifact_manifests = [
            {
                "artifact_ref": artifact_ref,
                "artifact_type": "HTTP_RAW_EXCHANGE",
                "content": exchange,
                "media_type": "application/json",
                "redaction_applied": True,
            }
        ]
        return envelope(
            f"{method} {status_code} {safe_final_url}",
            result.model_dump(mode="json", by_alias=True),
            header_truncated or result.body_truncated,
        )
    finally:
        if owned:
            await http.aclose()


def _cookie_data(set_cookie_headers: list[str]) -> tuple[list[dict[str, Any]], bool]:
    cookies: list[dict[str, Any]] = []
    truncated = len(set_cookie_headers) > MAX_COOKIES
    for raw in set_cookie_headers[:MAX_COOKIES]:
        parsed = SimpleCookie()
        parsed.load(raw)
        for name, morsel in parsed.items():
            expires, expiry_truncated = _cap(morsel["expires"] or None)
            cookies.append(
                {
                    "name": name,
                    "value_length": len(morsel.value),
                    "secure": bool(morsel["secure"]),
                    "httponly": bool(morsel["httponly"]),
                    "samesite": morsel["samesite"] or None,
                    "domain": morsel["domain"] or None,
                    "path": morsel["path"] or None,
                    "expires": expires or None,
                }
            )
            truncated = truncated or expiry_truncated
    truncated = truncated or len(cookies) > MAX_COOKIES
    return cookies[:MAX_COOKIES], truncated


async def get_cookies(target: str, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    http, owned = _client_or_default(client)
    try:
        response, redirects = await _fetch(http, target)
        cookies, truncated = _cookie_data(response.headers.get_list("set-cookie"))
        result = CookieResult(
            final_url=str(response.url),
            status=response.status_code,
            redirects=redirects,
            cookies=cookies,
        )
        return envelope(
            f"{len(cookies)} cookies observed on {response.url}",
            result.model_dump(mode="json", by_alias=True),
            truncated,
        )
    finally:
        if owned:
            await http.aclose()


def _name(attributes: x509.Name) -> str:
    return attributes.rfc4514_string()


def _certificate_info(der: bytes, chain_valid: bool) -> tuple[dict[str, Any], bool]:
    certificate = x509.load_der_x509_certificate(der, default_backend())
    now = datetime.now(UTC)
    not_before = certificate.not_valid_before_utc
    not_after = certificate.not_valid_after_utc
    sans: list[str] = []
    try:
        extension = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(value) for value in extension.value.get_values_for_type(x509.DNSName)]
        sans.extend(str(value) for value in extension.value.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        pass
    truncated = len(sans) > MAX_SANS
    days = math.floor((not_after - now).total_seconds() / 86400)
    return {
        "protocol": None,
        "cipher": None,
        "chain_valid": chain_valid,
        "issuer": _name(certificate.issuer),
        "subject": _name(certificate.subject),
        "not_before": not_before,
        "not_after": not_after,
        "days_to_expiry": days,
        "sans": sans[:MAX_SANS],
    }, truncated


def _tls_error(exc: BaseException) -> ToolError:
    if isinstance(exc, TimeoutError):
        return ToolError("E_TIMEOUT", "TLS connection timed out")
    if isinstance(exc, (socket.gaierror, ConnectionRefusedError, ConnectionResetError)):
        return ToolError("E_CONNECT", "TLS connection failed")
    return ToolError("E_TLS", safe_message(exc, "TLS handshake failed"))


def _tls_handshake(target: str) -> tuple[dict[str, Any], bool]:
    parsed = urlsplit(target)
    port = parsed.port or 443
    verified = True
    try:
        context = ssl.create_default_context()
        with (
            socket.create_connection((parsed.hostname, port), timeout=TIMEOUT_SECONDS) as raw,
            context.wrap_socket(raw, server_hostname=parsed.hostname) as secure,
        ):
            der = secure.getpeercert(binary_form=True)
            info, truncated = _certificate_info(der, True)
            info["protocol"] = secure.version()
            info["cipher"] = secure.cipher()[0] if secure.cipher() else None
            return info, truncated
    except ssl.SSLCertVerificationError:
        verified = False
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise _tls_error(exc) from exc

    try:
        context = ssl._create_unverified_context()
        with (
            socket.create_connection((parsed.hostname, port), timeout=TIMEOUT_SECONDS) as raw,
            context.wrap_socket(raw, server_hostname=parsed.hostname) as secure,
        ):
            der = secure.getpeercert(binary_form=True)
            info, truncated = _certificate_info(der, verified)
            info["protocol"] = secure.version()
            info["cipher"] = secure.cipher()[0] if secure.cipher() else None
            return info, truncated
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise _tls_error(exc) from exc


async def get_tls_info(target: str) -> dict[str, Any]:
    _validate_target(target)
    if urlsplit(target).scheme != "https":
        raise ProbeError("E_TLS", "TLS probe requires an https target")
    info, truncated = await asyncio.to_thread(_tls_handshake, target)
    parsed = urlsplit(target)
    result = TLSInfoResult(hostname=parsed.hostname or "", port=parsed.port or 443, **info)
    return envelope(
        f"{result.protocol} {result.cipher} on {target}",
        result.model_dump(mode="json"),
        truncated,
    )


def _cors_headers(headers: httpx.Headers) -> tuple[dict[str, str], bool]:
    selected = {}
    truncated = False
    for name, value in headers.items():
        if name.lower().startswith("access-control-") or name.lower() == "vary":
            selected[name.lower()], was_truncated = _cap(value)
            truncated = truncated or was_truncated
    return selected, truncated


def _vary_includes_origin(*headers: dict[str, str]) -> bool:
    values = ",".join(header.get("vary", "") for header in headers)
    return any(token.strip().lower() == "origin" for token in values.split(","))


async def get_cors_policy(target: str, client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    http, owned = _client_or_default(client)
    try:
        simple, simple_redirects = await _fetch(http, target, headers={"Origin": TEST_ORIGIN})
        preflight, preflight_redirects = await _fetch(
            http,
            target,
            method="OPTIONS",
            headers={
                "Origin": TEST_ORIGIN,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        simple_headers, simple_truncated = _cors_headers(simple.headers)
        preflight_headers, preflight_truncated = _cors_headers(preflight.headers)
        allow_origin = simple_headers.get("access-control-allow-origin") or preflight_headers.get(
            "access-control-allow-origin"
        )
        allow_credentials = (
            simple_headers.get("access-control-allow-credentials")
            or preflight_headers.get("access-control-allow-credentials", "")
        ).lower() == "true"
        reflected = allow_origin == TEST_ORIGIN
        wildcard = allow_origin == "*"
        result = CORSPolicyResult(
            origin_tested=TEST_ORIGIN,
            simple=CORSExchange(
                status=simple.status_code,
                headers=simple_headers,
                redirects=simple_redirects,
            ),
            preflight=CORSExchange(
                status=preflight.status_code,
                headers=preflight_headers,
                redirects=preflight_redirects,
            ),
            allow_origin=allow_origin,
            allow_credentials=allow_credentials,
            origin_reflected=reflected,
            wildcard_origin=wildcard,
            vary_includes_origin=_vary_includes_origin(simple_headers, preflight_headers),
        )
        return envelope(
            (
                f"CORS allow-origin={allow_origin or 'absent'} "
                f"credentials={str(allow_credentials).lower()}"
            ),
            result.model_dump(mode="json", by_alias=True),
            simple_truncated or preflight_truncated,
        )
    finally:
        if owned:
            await http.aclose()
