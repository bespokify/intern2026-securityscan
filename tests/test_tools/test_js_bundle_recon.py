"""Unit tests for bounded same-origin JS bundle endpoint & parameter extraction."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.recon.js_bundle import (
    extract_endpoints_from_js,
    extract_js_bundle_surface,
)


def test_extract_endpoints_from_js_angular_react_and_express_clients() -> None:
    sample_js = """
    this.http.get('/rest/products/search?q=' + term);
    axios.post('/api/Feedbacks', { comment: c, rating: r, captchaId: id });
    fetch(
        '/v1/users/profile?include=roles',
        { method: 'PUT', body: JSON.stringify({ email, bio }) }
    );
    fetch('https://evil.other.test/api/leak?secret=1');
    const logo = '/assets/logo.png';
    const bundle = '/static/main.bundle.js';
    const sameOriginAbs = fetch('http://127.0.0.1:3000/api/Cards?active=true', { method: 'GET' });
    """
    items = extract_endpoints_from_js(sample_js, base_origin="http://127.0.0.1:3000")
    by_key = {(i["method"], i["path"]): i for i in items}

    assert ("GET", "/rest/products/search") in by_key
    assert "q" in by_key[("GET", "/rest/products/search")]["query_params"]

    assert ("POST", "/api/Feedbacks") in by_key
    assert {"comment", "rating", "captchaId"}.issubset(
        set(by_key[("POST", "/api/Feedbacks")]["body_params"])
    )

    assert ("PUT", "/v1/users/profile") in by_key
    assert "include" in by_key[("PUT", "/v1/users/profile")]["query_params"]
    assert {"email", "bio"}.issubset(set(by_key[("PUT", "/v1/users/profile")]["body_params"]))

    assert ("GET", "/api/Cards") in by_key
    assert "active" in by_key[("GET", "/api/Cards")]["query_params"]

    # Cross-origin URLs and static assets must never be emitted.
    assert all("evil.other.test" not in i["path"] for i in items)
    assert all("leak" not in i["path"] for i in items)
    assert all(not i["path"].endswith((".png", ".js", ".css")) for i in items)


def test_extract_endpoints_from_js_handles_template_literals_and_binary_noise() -> None:
    sample_js = (
        "\x00\x01\xff"
        "const u = `/api/baskets/${bid}/items?currency=usd`;\n"
        "this.httpClient.delete(`/api/BasketItems/${itemId}`);\n"
        "axios.patch('/rest/user/whoami', { username: u, role: 'user' });\n"
    )
    items = extract_endpoints_from_js(sample_js, base_origin="http://localhost:3000")
    by_key = {(i["method"], i["path"]): i for i in items}

    assert ("DELETE", "/api/BasketItems/{param}") in by_key
    assert ("PATCH", "/rest/user/whoami") in by_key
    assert {"username", "role"}.issubset(
        set(by_key[("PATCH", "/rest/user/whoami")]["body_params"])
    )
    assert ("GET", "/api/baskets/{param}/items") in by_key
    assert "currency" in by_key[("GET", "/api/baskets/{param}/items")]["query_params"]


def test_js_bundle_extracts_angular_rest_query_and_post_json_params() -> None:
    sample_js = """
    this.http.get(this.host + '/rest/products/search?q=' + criteria);
    this.http.post(this.host + '/rest/user/login', { email: user.email, password: user.password });
    this.http.get(`${this.hostServer}/rest/track-order/${id}?format=json`);
    const logo = '/assets/logo.png';
    """
    items = extract_endpoints_from_js(sample_js, base_origin="http://127.0.0.1:3000")
    by_key = {(i["method"], i["path"]): i for i in items}

    assert ("GET", "/rest/products/search") in by_key
    assert "q" in by_key[("GET", "/rest/products/search")]["query_params"]

    assert ("POST", "/rest/user/login") in by_key
    assert {"email", "password"}.issubset(set(by_key[("POST", "/rest/user/login")]["body_params"]))

    assert ("GET", "/rest/track-order/{param}") in by_key
    assert "format" in by_key[("GET", "/rest/track-order/{param}")]["query_params"]
    assert all(not i["path"].endswith(".png") for i in items)


def test_extract_js_bundle_surface_enforces_same_origin_and_size_caps() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        if url == "http://127.0.0.1:3000/":
            html = (
                "<html><head>"
                '<script src="/app.js"></script>'
                '<script src="https://cdn.other.invalid/tracker.js"></script>'
                '<script src="/huge.js"></script>'
                "</head><body>ok</body></html>"
            )
            return httpx.Response(200, text=html, headers={"content-type": "text/html"})
        if url == "http://127.0.0.1:3000/app.js":
            js = (
                "this.http.get('/rest/products/search?q=' + q); "
                "axios.post('/api/Login', { email: e, password: p });"
            )
            return httpx.Response(200, text=js, headers={"content-type": "application/javascript"})
        if url == "http://127.0.0.1:3000/huge.js":
            # Oversized payload exceeding max_bytes_per_file=200
            js = "fetch('/api/Hidden', { method: 'POST' });" + ("A" * 500)
            return httpx.Response(200, text=js, headers={"content-type": "application/javascript"})
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    result = asyncio.run(
        extract_js_bundle_surface(
            "http://127.0.0.1:3000/",
            max_files=5,
            max_bytes_per_file=200,
            max_total_bytes=10_000,
            transport=transport,
        )
    )

    assert result["truncated"] is True
    assert all("cdn.other.invalid" not in u for u in requested_urls)

    data = result["data"]
    assert data["origin"] == "http://127.0.0.1:3000"
    assert "http://127.0.0.1:3000/app.js" in data["scripts_scanned"]
    assert "https://cdn.other.invalid/tracker.js" not in data["scripts_scanned"]
    assert isinstance(data["artifact_manifests"], list)

    by_key = {(ep["method"], ep["path"]): ep for ep in data["endpoints"]}
    assert ("GET", "/rest/products/search") in by_key
    assert ("POST", "/api/Login") in by_key
    assert {"email", "password"}.issubset(set(by_key[("POST", "/api/Login")]["body_params"]))


def test_extract_js_bundle_surface_enforces_max_files_and_validates_headers() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        return httpx.Response(
            200,
            text=f"fetch('/api/item{len(requested_urls)}');",
            headers={"content-type": "application/javascript"},
        )

    transport = httpx.MockTransport(handler)
    result = asyncio.run(
        extract_js_bundle_surface(
            "http://127.0.0.1:3000/",
            script_urls=[
                "/a.js",
                "/b.js",
                "/c.js",
                "https://evil.example/d.js",
            ],
            max_files=2,
            transport=transport,
        )
    )
    assert result["truncated"] is True
    assert len(result["data"]["scripts_scanned"]) == 2
    assert len(requested_urls) == 2

    with pytest.raises(ToolError) as exc_info:
        asyncio.run(
            extract_js_bundle_surface(
                "http://127.0.0.1:3000/",
                headers={"Authorization": "Bearer abc\r\nX-Injected: 1"},
                transport=transport,
            )
        )
    assert exc_info.value.code == "E_INVALID_ARGUMENT"


def test_js_bundle_infers_login_keys_across_3_arg_http_post_with_headers() -> None:
    padding = " " * 380
    bundle = (
        "class UserService{"
        "login(e){return this.http.post(this.host+'/rest/user/login',e,{headers:this.hdrs})}"
        "}"
        f"class LoginCmp{{submit(){{this.user={{email:this.a,password:this.b}};{padding}"
        "this.userService.login(this.user)}}}"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            text=bundle,
            headers={"content-type": "application/javascript"},
        )

    result = asyncio.run(
        extract_js_bundle_surface(
            "http://127.0.0.1:3000/",
            script_urls=["/main.js"],
            transport=httpx.MockTransport(handler),
        )
    )
    by_key = {(ep["method"], ep["path"]): ep for ep in result["data"]["endpoints"]}
    assert ("POST", "/rest/user/login") in by_key
    assert {"email", "password"}.issubset(set(by_key[("POST", "/rest/user/login")]["body_params"]))
