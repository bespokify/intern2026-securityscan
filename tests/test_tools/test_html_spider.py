"""Unit tests for HTML spider Markdown portal links and Playwright cookie-jar hydration."""

from __future__ import annotations

import asyncio

import httpx

from mcp_servers.websec_tools.recon.browser import _split_cookie_header_for_playwright
from mcp_servers.websec_tools.recon.html_spider import crawl_html_surface


def test_html_spider_follows_markdown_relative_links_outside_scripts_and_discovers_forms() -> None:
    pages = {
        "/": (302, {"Location": "/learn"}, ""),
        "/learn": (
            200,
            {"Content-Type": "text/html"},
            '<a href="/learn/vulnerability/a1">A1</a>'
            '<script>const fake = "[x](/script_trap)";</script>',
        ),
        "/learn/vulnerability/a1": (
            200,
            {"Content-Type": "text/html"},
            '<div class="markdown">'
            "* [Ping](/app/ping)\n* [Products](/app/products)\n"
            "* [Logout](/logout)\n* [Evil](https://evil.example/pwn)\n"
            "* [Proto](//evil.example/proto)"
            "</div>",
        ),
        "/app/ping": (
            200,
            {"Content-Type": "text/html"},
            '<form method="POST" action="/app/ping"><input name="address"></form>',
        ),
        "/app/products": (
            200,
            {"Content-Type": "text/html"},
            '<form method="POST" action="/app/products"><input name="name"></form>',
        ),
    }

    def handler(req: httpx.Request) -> httpx.Response:
        status, hdrs, body = pages.get(req.url.path, (404, {"Content-Type": "text/html"}, ""))
        return httpx.Response(status, headers=hdrs, text=body)

    res = asyncio.run(
        crawl_html_surface(
            "http://lab.local/",
            headers={"Cookie": "connect.sid=s123"},
            max_pages=20,
            max_depth=3,
            transport=httpx.MockTransport(handler),
        )
    )
    eps = {(e["method"], e["path"]): e["form_params"] for e in res["data"]["endpoints"]}
    assert eps.get(("POST", "/app/ping")) == ["address"]
    assert eps.get(("POST", "/app/products")) == ["name"]
    assert ("GET", "/script_trap") not in eps
    assert ("GET", "/logout") not in eps


def test_split_cookie_header_for_playwright_hydrates_cookies_and_strips_header() -> None:
    clean_headers, pw_cookies = _split_cookie_header_for_playwright(
        "http://192.168.137.1:9090/login",
        {"Cookie": "connect.sid=abc; theme=dark", "X-Test": "1"},
    )
    assert clean_headers == {"X-Test": "1"}
    assert pw_cookies == [
        {"name": "connect.sid", "value": "abc", "url": "http://192.168.137.1:9090"},
        {"name": "theme", "value": "dark", "url": "http://192.168.137.1:9090"},
    ]
    https_headers, https_cookies = _split_cookie_header_for_playwright(
        "https://app.example.com/login",
        {"cookie": "sid=xyz"},
    )
    assert https_headers == {}
    assert https_cookies == [
        {"name": "sid", "value": "xyz", "url": "https://app.example.com", "secure": True}
    ]
