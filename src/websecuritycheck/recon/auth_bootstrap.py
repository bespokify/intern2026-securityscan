"""Automated authentication bootstrap & session lifecycle (Stage 3 Task 3.3)."""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Mapping, Sequence
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urljoin, urlsplit

import httpx
import yaml
from pydantic import Field, ValidationError, model_validator

from websecuritycheck.domain.models import StrictModel
from websecuritycheck.policy.redaction import redact_text, redact_url
from websecuritycheck.policy.scope_guard import in_scope, normalize_scope

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
MAX_AUTH_RESPONSE_BYTES = 2 * 1024 * 1024

DEFAULT_CSRF_FIELD_NAMES: tuple[str, ...] = (
    "csrfmiddlewaretoken",
    "_csrf",
    "csrf_token",
    "authenticity_token",
)

_CSRF_COOKIE_TO_HEADER: dict[str, str] = {
    "csrftoken": "X-CSRFToken",
    "xsrf-token": "X-XSRF-TOKEN",
}


def _cookies_map_preferring_root(
    entries: Sequence[tuple[str, str, str]],
) -> dict[str, str]:
    """Build cookie name->value map preferring root Path=/ over narrower sub-paths.

    Each entry is ``(name, value, path)``. For duplicate cookie names, a shorter
    path (with ``"/"`` having highest priority) wins; for equal path length, the
    later entry wins so rotated cookies overwrite stale ones.
    """
    chosen: dict[str, tuple[int, str, str]] = {}
    for name, value, raw_path in entries:
        if not name or not value:
            continue
        path = (raw_path or "/").strip() or "/"
        rank = 0 if path == "/" else len(path)
        key = name.strip().casefold()
        prev = chosen.get(key)
        if prev is None or rank <= prev[0]:
            chosen[key] = (rank, name.strip(), value)
    return {orig_name: val for _rank, orig_name, val in chosen.values()}


def _csrf_companion_headers(cookies: Mapping[str, str]) -> dict[str, str]:
    """Derive standard CSRF companion headers from session cookies (Django/Angular/Laravel)."""
    out: dict[str, str] = {}
    for name, value in cookies.items():
        if not value:
            continue
        norm_name = name.strip().casefold()
        header_name = _CSRF_COOKIE_TO_HEADER.get(norm_name)
        if header_name is None:
            continue
        candidate_val = unquote(value) if norm_name == "xsrf-token" else value
        valid_name, valid_val = _validate_header_pair(header_name, candidate_val)
        out[valid_name] = valid_val
    return out

COMMON_TOKEN_PATHS: tuple[str, ...] = (
    "token",
    "access_token",
    "accessToken",
    "jwt",
    "authentication.token",
    "data.token",
    "data.access_token",
    "user.token",
)


class AuthBootstrapError(RuntimeError):
    """Raised when automated auth bootstrap or pre-scan auth health check fails."""


class AuthBootstrapConfig(StrictModel):
    """Schema for ``--auth-config auth.yaml`` supporting 3 login modes."""

    mode: Literal["json_api", "html_form", "storage_state"]
    login_url: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    token_path: str = "token"
    header_name: str = "Authorization"
    header_prefix: str = "Bearer "
    form_fields: dict[str, str] = Field(default_factory=dict)
    csrf_field_names: tuple[str, ...] = DEFAULT_CSRF_FIELD_NAMES
    storage_state_path: str | None = None
    local_storage_token_key: str | None = None
    verify_url: str | None = None
    expected_status: tuple[int, ...] = (200,)
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=60.0)
    max_relogins: int = Field(default=1, ge=0, le=3)

    @model_validator(mode="after")
    def _validate_mode_requirements(self) -> AuthBootstrapConfig:
        if self.mode in {"json_api", "html_form"} and not self.login_url:
            raise ValueError(f"mode={self.mode!r} requires 'login_url'")
        if self.mode == "storage_state" and not self.storage_state_path:
            raise ValueError("mode='storage_state' requires 'storage_state_path'")
        return self


class AuthBootstrapResult(StrictModel):
    """Materialized authentication headers and optional Playwright storage state."""

    headers: dict[str, str] = Field(default_factory=dict)
    storage_state_path: str | None = None
    healthy: bool = True


class _HiddenInputParser(HTMLParser):
    """Extract hidden ``<input>`` name/value pairs regardless of attribute order."""

    def __init__(self) -> None:
        super().__init__()
        self.hidden_inputs: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "input":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if attr_map.get("type", "").lower() == "hidden" and attr_map.get("name"):
            self.hidden_inputs[attr_map["name"]] = attr_map.get("value", "")


def _expand_env_vars(value: Any) -> Any:
    if isinstance(value, str):
        def _sub(match: re.Match[str]) -> str:
            var_name = match.group(1)
            env_val = os.environ.get(var_name)
            if env_val is None:
                raise AuthBootstrapError(
                    f"Environment variable ${{{var_name}}} referenced in auth config is not set"
                )
            return env_val

        return _ENV_VAR_RE.sub(_sub, value)
    if isinstance(value, dict):
        return {k: _expand_env_vars(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env_vars(v) for v in value]
    return value


def _extract_json_path(data: Any, dot_path: str, *, strict: bool = False) -> str | None:
    curr = data
    for segment in dot_path.split("."):
        if strict:
            if not segment or not isinstance(curr, Mapping) or segment not in curr:
                return None
            curr = curr[segment]
        else:
            seg = segment.strip()
            if not seg:
                continue
            if isinstance(curr, dict) and seg in curr:
                curr = curr[seg]
            else:
                return None
    return str(curr) if isinstance(curr, (str, int, float)) and str(curr).strip() else None


def _validate_header_pair(name: str, value: str) -> tuple[str, str]:
    clean_name = name.strip()
    if not clean_name or any(
        ch.isspace() or ch == ":" or ord(ch) < 32 or ord(ch) == 127 for ch in clean_name
    ):
        raise AuthBootstrapError("Invalid outbound auth header name")
    if any(ch in {"\r", "\n", "\x00"} for ch in value):
        raise AuthBootstrapError("Invalid control character in outbound auth header value")
    return clean_name, value


def _validate_cookie_pair(name: str, value: str) -> tuple[str, str]:
    clean_name = name.strip()
    if not clean_name or any(
        ch.isspace() or ch in {":", ";", "="} or ord(ch) < 32 or ord(ch) == 127
        for ch in clean_name
    ):
        raise AuthBootstrapError("Invalid cookie name in login response")
    if ";" in value or any(ch in {"\r", "\n", "\x00"} for ch in value):
        raise AuthBootstrapError("Invalid cookie value in login response")
    return clean_name, value


async def _read_bounded_bytes(response: httpx.Response, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    received = 0
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        remaining = max_bytes - received
        if len(chunk) > remaining:
            if remaining > 0:
                chunks.append(chunk[:remaining])
            break
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.casefold()
    host = (parsed.hostname or "").rstrip(".").casefold()
    if scheme not in {"http", "https"} or not host:
        return None
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, effective_port)


def _cookie_domain_matches(cookie_domain: str, target_host: str) -> bool:
    dom = cookie_domain.strip().lstrip(".").rstrip(".").casefold()
    host = target_host.strip().rstrip(".").casefold()
    if not dom or not host:
        return False
    return host == dom or host.endswith("." + dom)


def load_auth_config(config_path: str | Path) -> AuthBootstrapConfig:
    """Load and validate an ``auth.yaml`` (or JSON) configuration file."""
    path = Path(config_path)
    if not path.is_file():
        raise AuthBootstrapError(f"Auth config file does not exist: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise AuthBootstrapError(
            f"Failed to parse auth config {path}: {redact_text(str(exc), max_chars=200)}"
        ) from exc
    if not isinstance(raw_data, dict):
        raise AuthBootstrapError(f"Auth config {path} must be a YAML/JSON mapping")
    # Validate schema BEFORE expanding ${ENV_VAR} secrets so validation errors never leak them.
    try:
        unexpanded = AuthBootstrapConfig.model_validate(raw_data)
    except ValidationError as exc:
        summary = "; ".join(
            f"{'.'.join(str(p) for p in err.get('loc', ()))}: {err.get('msg', 'invalid')}"
            for err in exc.errors(include_input=False)
        )
        raise AuthBootstrapError(f"Invalid auth config {path}: {summary}") from None
    except Exception as exc:
        raise AuthBootstrapError(
            f"Invalid auth config {path}: {redact_text(str(exc), max_chars=200)}"
        ) from None

    return unexpanded.model_copy(
        update={
            "payload": _expand_env_vars(unexpanded.payload),
            "form_fields": _expand_env_vars(unexpanded.form_fields),
        }
    )


class AuthSessionManager:
    """Scope-guarded authentication bootstrapper with pre-scan health check & 1x re-login."""

    def __init__(
        self,
        config: AuthBootstrapConfig,
        *,
        target_url: str,
        authorized_scope: Sequence[str],
        excluded_scope: Sequence[str] = (),
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._target_url = target_url.rstrip("/")
        self._scope_entries = normalize_scope(list(authorized_scope))
        self._excluded_entries = normalize_scope(list(excluded_scope)) if excluded_scope else []
        if _origin_tuple(self._target_url) is None:
            raise AuthBootstrapError(
                f"Invalid auth target_url {redact_url(self._target_url)!r}"
            )
        if not in_scope(self._target_url, self._scope_entries).allowed:
            raise AuthBootstrapError(
                f"Auth target URL {redact_url(self._target_url)!r} is outside authorized_scope"
            )
        if self._excluded_entries and in_scope(self._target_url, self._excluded_entries).allowed:
            raise AuthBootstrapError(
                f"Auth target URL {redact_url(self._target_url)!r} matches excluded_scope"
            )
        self._transport = transport
        self._headers: dict[str, str] = {}
        self._storage_state_path: str | None = None
        self._relogin_count = 0

    @property
    def current_headers(self) -> dict[str, str]:
        return dict(self._headers)

    def _resolve_in_scope_url(self, raw_url: str) -> str:
        resolved = urljoin(self._target_url + "/", raw_url)
        if not in_scope(resolved, self._scope_entries).allowed:
            raise AuthBootstrapError(
                f"Auth URL {redact_url(resolved)!r} is outside authorized_scope"
            )
        if self._excluded_entries and in_scope(resolved, self._excluded_entries).allowed:
            raise AuthBootstrapError(
                f"Auth URL {redact_url(resolved)!r} matches excluded_scope"
            )
        return resolved

    def _build_client(self) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {
            "timeout": float(self._config.timeout_seconds),
            "follow_redirects": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.AsyncClient(**kwargs)

    async def exchange_credentials(
        self,
        *,
        login_url: str,
        json_body: Mapping[str, Any] | None = None,
        form_body: Mapping[str, str] | None = None,
        token_json_path: str | None = None,
        token_header: str = "Authorization",
        token_prefix: str = "Bearer ",
        extra_headers: Mapping[str, str] | None = None,
    ) -> tuple[dict[str, str], dict[str, str]]:
        """POST credentials to an in-scope endpoint and return validated ``(headers, cookies)``.

        Unlike ``bootstrap()``, this performs a direct POST without a pre-flight GET
        (supporting POST-only endpoints), preserves ``Set-Cookie`` headers alongside any
        extracted token header, permits cookie-less 2xx responses, and validates
        ``token_json_path`` strictly (rejecting empty segments such as ``"a..b"``).
        """
        if json_body is None and form_body is None:
            raise AuthBootstrapError(
                "exchange_credentials requires either json_body or form_body"
            )
        resolved_url = self._resolve_in_scope_url(login_url)

        req_headers: dict[str, str] = {}
        if extra_headers:
            for k, v in extra_headers.items():
                clean_k, clean_v = _validate_header_pair(k, v)
                req_headers[clean_k] = clean_v

        post_kwargs: dict[str, Any] = {}
        if json_body is not None:
            post_kwargs["json"] = dict(json_body)
        else:
            post_kwargs["data"] = dict(form_body or {})
        if req_headers:
            post_kwargs["headers"] = req_headers

        async with self._build_client() as client:
            try:
                async with client.stream("POST", resolved_url, **post_kwargs) as resp:
                    status_code = resp.status_code
                    raw_body = await _read_bounded_bytes(resp, MAX_AUTH_RESPONSE_BYTES)
                    raw_cookies = list(resp.cookies.items())
            except httpx.HTTPError as exc:
                raise AuthBootstrapError(
                    f"Login request failed ({redact_url(resolved_url)}): "
                    f"{redact_text(str(exc), max_chars=200)}"
                ) from exc

        if status_code >= 400:
            raise AuthBootstrapError(
                f"Login endpoint rejected credentials (HTTP {status_code}) "
                f"at {redact_url(resolved_url)}"
            )

        cookies: dict[str, str] = {}
        for c_name, c_val in raw_cookies:
            if not isinstance(c_name, str) or not isinstance(c_val, str):
                continue
            clean_cname, clean_cval = _validate_cookie_pair(c_name, c_val)
            cookies[clean_cname] = clean_cval

        headers: dict[str, str] = {}
        if token_json_path:
            if any(not seg for seg in token_json_path.split(".")):
                raise AuthBootstrapError(f"Invalid token_json_path {token_json_path!r}")
            try:
                body_json = json.loads(raw_body.decode("utf-8", errors="replace"))
            except Exception as exc:
                raise AuthBootstrapError(
                    f"Login response was not valid JSON (status {status_code}) "
                    f"at {redact_url(resolved_url)}"
                ) from exc
            token = _extract_json_path(body_json, token_json_path, strict=True)
            if not token:
                raise AuthBootstrapError(
                    f"token_json_path {token_json_path!r} not found in login response"
                )
            h_name, h_val = _validate_header_pair(token_header, f"{token_prefix}{token}")
            headers[h_name] = h_val

        return headers, cookies

    async def _login_json_api(self) -> dict[str, str]:
        assert self._config.login_url is not None
        login_url = self._resolve_in_scope_url(self._config.login_url)
        async with self._build_client() as client:
            try:
                async with client.stream(
                    "POST",
                    login_url,
                    json=self._config.payload,
                    headers={"Content-Type": "application/json"},
                ) as resp:
                    status_code = resp.status_code
                    raw_body = await _read_bounded_bytes(resp, MAX_AUTH_RESPONSE_BYTES)
            except httpx.HTTPError as exc:
                raise AuthBootstrapError(
                    f"JSON API login request failed ({redact_url(login_url)}): "
                    f"{redact_text(str(exc), max_chars=200)}"
                ) from exc
            if status_code >= 400:
                raise AuthBootstrapError(
                    f"JSON API login rejected with HTTP {status_code} "
                    f"at {redact_url(login_url)}"
                )
            try:
                body = json.loads(raw_body.decode("utf-8", errors="replace"))
            except Exception as exc:
                raise AuthBootstrapError(
                    f"JSON API login returned non-JSON response at {redact_url(login_url)}"
                ) from exc

            cookie_pairs = [
                f"{c.name}={c.value}" for c in client.cookies.jar if c.value is not None
            ]
            result_headers: dict[str, str] = {}
            if cookie_pairs:
                _, cookie_val = _validate_header_pair("Cookie", "; ".join(cookie_pairs))
                result_headers["Cookie"] = cookie_val
                jar_cookies = _cookies_map_preferring_root(
                    [
                        (c.name, c.value, getattr(c, "path", "/") or "/")
                        for c in client.cookies.jar
                        if c.value is not None
                    ]
                )
                for h_name, h_val in _csrf_companion_headers(jar_cookies).items():
                    if not any(k.casefold() == h_name.casefold() for k in result_headers):
                        result_headers[h_name] = h_val

            token: str | None = None
            if self._config.token_path == "auto":
                for candidate_path in COMMON_TOKEN_PATHS:
                    token = _extract_json_path(body, candidate_path)
                    if token:
                        break
            else:
                token = _extract_json_path(body, self._config.token_path)

            if token:
                name, value = _validate_header_pair(
                    self._config.header_name, f"{self._config.header_prefix}{token}"
                )
                result_headers[name] = value

            if not result_headers:
                raise AuthBootstrapError(
                    f"Token path {self._config.token_path!r} not found in login response"
                )
            return result_headers

    async def _login_html_form(self) -> dict[str, str]:
        assert self._config.login_url is not None
        login_url = self._resolve_in_scope_url(self._config.login_url)
        async with self._build_client() as client:
            try:
                async with client.stream("GET", login_url) as get_resp:
                    get_status = get_resp.status_code
                    get_body = await _read_bounded_bytes(get_resp, MAX_AUTH_RESPONSE_BYTES)
            except httpx.HTTPError as exc:
                raise AuthBootstrapError(
                    f"HTML form login GET failed ({redact_url(login_url)}): "
                    f"{redact_text(str(exc), max_chars=200)}"
                ) from exc
            if get_status >= 400:
                raise AuthBootstrapError(
                    f"HTML form login GET rejected with HTTP {get_status} "
                    f"at {redact_url(login_url)}"
                )

            parser = _HiddenInputParser()
            parser.feed(get_body.decode("utf-8", errors="replace"))
            parser.close()
            form_data = dict(self._config.form_fields)
            cookie_map = {c.name: c.value for c in client.cookies.jar if c.value is not None}
            for csrf_name in self._config.csrf_field_names:
                if csrf_name in form_data:
                    continue
                if csrf_name in parser.hidden_inputs:
                    form_data[csrf_name] = parser.hidden_inputs[csrf_name]
                elif csrf_name in cookie_map:
                    form_data[csrf_name] = cookie_map[csrf_name]

            pre_post_cookies = dict(cookie_map)
            try:
                async with client.stream("POST", login_url, data=form_data) as post_resp:
                    post_status = post_resp.status_code
                    post_set_cookies = post_resp.headers.get_list("set-cookie")
                    await _read_bounded_bytes(post_resp, MAX_AUTH_RESPONSE_BYTES)
            except httpx.HTTPError as exc:
                raise AuthBootstrapError(
                    f"HTML form login POST failed ({redact_url(login_url)}): "
                    f"{redact_text(str(exc), max_chars=200)}"
                ) from exc
            if post_status >= 400:
                raise AuthBootstrapError(
                    f"HTML form login rejected with HTTP {post_status} "
                    f"at {redact_url(login_url)}"
                )

            csrf_cookie_names = {
                name.casefold()
                for name in (*self._config.csrf_field_names, "csrftoken", "_csrf", "xsrf-token")
            }
            post_cookies = {c.name: c.value for c in client.cookies.jar if c.value is not None}
            pre_non_csrf = {
                k: v for k, v in pre_post_cookies.items() if k.casefold() not in csrf_cookie_names
            }
            post_non_csrf = {
                k: v for k, v in post_cookies.items() if k.casefold() not in csrf_cookie_names
            }
            if post_status == 200 and (
                not post_set_cookies or post_non_csrf == pre_non_csrf
            ):
                raise AuthBootstrapError(
                    f"HTML form login at {redact_url(login_url)} returned HTTP 200 with "
                    "no new session cookie (check credentials)"
                )

            cookie_pairs = [
                f"{c.name}={c.value}" for c in client.cookies.jar if c.value is not None
            ]
            if not cookie_pairs:
                raise AuthBootstrapError(
                    f"HTML form login at {redact_url(login_url)} returned no session cookies"
                )
            _, cookie_header = _validate_header_pair("Cookie", "; ".join(cookie_pairs))
            headers = {"Cookie": cookie_header}
            post_cookie_map = _cookies_map_preferring_root(
                [
                    (c.name, c.value, getattr(c, "path", "/") or "/")
                    for c in client.cookies.jar
                    if c.value is not None
                ]
            )
            for h_name, h_val in _csrf_companion_headers(post_cookie_map).items():
                if not any(k.casefold() == h_name.casefold() for k in headers):
                    headers[h_name] = h_val
            return headers

    def _load_storage_state(self) -> tuple[dict[str, str], str]:
        assert self._config.storage_state_path is not None
        path = Path(self._config.storage_state_path)
        if not path.is_file():
            raise AuthBootstrapError(f"Playwright storage_state file not found: {path}")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AuthBootstrapError(
                f"Invalid storage_state JSON {path}: {redact_text(str(exc), max_chars=200)}"
            ) from exc
        if not isinstance(data, dict):
            raise AuthBootstrapError(f"storage_state {path} must be a JSON object")

        target_origin = _origin_tuple(self._target_url)
        if target_origin is None:
            raise AuthBootstrapError(
                f"Invalid auth target_url {redact_url(self._target_url)!r}"
            )
        target_scheme, target_host, _target_port = target_origin
        now = time.time()
        cookies = data.get("cookies") or []
        cookie_pairs: list[str] = []
        matched_entries: list[tuple[str, str, str]] = []
        if isinstance(cookies, list):
            for c in cookies:
                if not isinstance(c, dict):
                    continue
                name = str(c.get("name") or "").strip()
                value = str(c.get("value") or "")
                domain = str(c.get("domain") or "")
                cookie_path = str(c.get("path") or "/")
                is_secure = bool(c.get("secure", False))
                expires = c.get("expires", -1)
                if is_secure and target_scheme != "https":
                    continue
                if isinstance(expires, (int, float)) and expires > 0 and expires < now:
                    continue
                if name and _cookie_domain_matches(domain, target_host):
                    _validate_header_pair("Cookie", f"{name}={value}")
                    cookie_pairs.append(f"{name}={value}")
                    matched_entries.append((name, value, cookie_path))

        headers: dict[str, str] = {}
        if cookie_pairs:
            _, cookie_header = _validate_header_pair("Cookie", "; ".join(cookie_pairs))
            headers["Cookie"] = cookie_header
            matched_cookies = _cookies_map_preferring_root(matched_entries)
            for h_name, h_val in _csrf_companion_headers(matched_cookies).items():
                if not any(k.casefold() == h_name.casefold() for k in headers):
                    headers[h_name] = h_val

        if self._config.local_storage_token_key:
            for origin_entry in data.get("origins") or []:
                if not isinstance(origin_entry, dict):
                    continue
                origin_url = str(origin_entry.get("origin") or "")
                entry_origin = _origin_tuple(origin_url)
                if entry_origin is None or entry_origin != target_origin:
                    continue
                for ls in origin_entry.get("localStorage") or []:
                    if (
                        isinstance(ls, dict)
                        and ls.get("name") == self._config.local_storage_token_key
                        and ls.get("value")
                    ):
                        h_name, h_val = _validate_header_pair(
                            self._config.header_name,
                            f"{self._config.header_prefix}{ls['value']}",
                        )
                        headers[h_name] = h_val
                        break

        return headers, str(path)

    async def check_health(self) -> bool:
        """Verify active session against ``verify_url`` (returns True if no verify_url set)."""
        if not self._config.verify_url:
            return True
        verify_url = self._resolve_in_scope_url(self._config.verify_url)
        async with self._build_client() as client:
            try:
                async with client.stream("GET", verify_url, headers=self._headers) as resp:
                    status_code = resp.status_code
            except httpx.HTTPError:
                return False
            if status_code in {401, 403}:
                return False
            return status_code in self._config.expected_status

    async def _perform_login(self) -> None:
        if self._config.mode == "json_api":
            self._headers = await self._login_json_api()
            self._storage_state_path = None
        elif self._config.mode == "html_form":
            self._headers = await self._login_html_form()
            self._storage_state_path = None
        else:
            self._headers, self._storage_state_path = self._load_storage_state()

    async def bootstrap(self) -> AuthBootstrapResult:
        """Execute login and pre-scan auth health check."""
        await self._perform_login()
        healthy = await self.check_health()
        if not healthy:
            raise AuthBootstrapError(
                f"Auth health check failed at {redact_url(self._config.verify_url or '')}"
            )
        return AuthBootstrapResult(
            headers=dict(self._headers),
            storage_state_path=self._storage_state_path,
            healthy=True,
        )

    async def handle_auth_failure(self) -> bool:
        """Attempt at most ``max_relogins`` automatic re-login on mid-scan 401/403."""
        if self._relogin_count >= self._config.max_relogins:
            return False
        self._relogin_count += 1
        try:
            await self._perform_login()
            return await self.check_health()
        except AuthBootstrapError:
            return False


async def bootstrap_credential_login(
    *,
    target_url: str,
    login_url: str,
    username: str,
    password: str,
    authorized_scope: Sequence[str],
    mode: Literal["auto", "json_api", "html_form"] = "auto",
    user_field: str | None = None,
    pass_field: str = "password",
    token_path: str | None = None,
    header_name: str = "Authorization",
    header_prefix: str = "Bearer ",
    timeout_seconds: float = 15.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> AuthBootstrapResult:
    """Authenticate with username/password against an in-scope login endpoint.

    In ``mode="auto"``, tries JSON API login first (auto-detecting common token
    paths or session cookies) and falls back to HTML form login with CSRF
    extraction unless the error was a scope violation or explicit HTTP 401
    credential rejection (HTTP 403 CSRF rejections fall back to HTML form).
    """
    effective_user_field = (
        user_field.strip()
        if (user_field and user_field.strip())
        else ("email" if "@" in username else "username")
    )
    effective_pass_field = pass_field.strip() or "password"

    async def _run_json() -> AuthBootstrapResult:
        cfg = AuthBootstrapConfig(
            mode="json_api",
            login_url=login_url,
            payload={effective_user_field: username, effective_pass_field: password},
            token_path=(token_path.strip() if (token_path and token_path.strip()) else "auto"),
            header_name=header_name,
            header_prefix=header_prefix,
            timeout_seconds=timeout_seconds,
        )
        mgr = AuthSessionManager(
            cfg,
            target_url=target_url,
            authorized_scope=authorized_scope,
            transport=transport,
        )
        return await mgr.bootstrap()

    async def _run_form() -> AuthBootstrapResult:
        cfg = AuthBootstrapConfig(
            mode="html_form",
            login_url=login_url,
            form_fields={effective_user_field: username, effective_pass_field: password},
            timeout_seconds=timeout_seconds,
        )
        mgr = AuthSessionManager(
            cfg,
            target_url=target_url,
            authorized_scope=authorized_scope,
            transport=transport,
        )
        return await mgr.bootstrap()

    if mode == "json_api":
        return await _run_json()
    if mode == "html_form":
        return await _run_form()

    try:
        return await _run_json()
    except AuthBootstrapError as exc:
        msg = str(exc)
        if any(
            marker in msg
            for marker in ("outside authorized_scope", "excluded_scope", "HTTP 401")
        ):
            raise
        return await _run_form()


__all__ = [
    "COMMON_TOKEN_PATHS",
    "DEFAULT_CSRF_FIELD_NAMES",
    "AuthBootstrapConfig",
    "AuthBootstrapError",
    "AuthBootstrapResult",
    "AuthSessionManager",
    "bootstrap_credential_login",
    "load_auth_config",
]
