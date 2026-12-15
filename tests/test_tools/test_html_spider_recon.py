"""Unit tests for M1 passive HTML link and form spider."""

from __future__ import annotations

import asyncio

import httpx

from mcp_servers.websec_tools.recon.html_spider import crawl_html_surface


def test_html_spider_discovers_links_and_forms_across_depth_2() -> None:
    visited: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        visited.append(request.url.path)
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=(
                    "<html><body>"
                    '<a href="/sql_lab">SQL Lab</a>'
                    '<a href="/logout">Logout</a>'
                    '<a href="https://evil.other/phish">External</a>'
                    '<a href="/static/app.css">CSS</a>'
                    "</body></html>"
                ),
            )
        if request.url.path == "/sql_lab":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=(
                    "<html><body>"
                    '<form method="POST" action="/sql_lab">'
                    '<input type="hidden" name="csrfmiddlewaretoken" value="tok123">'
                    '<input type="text" name="query">'
                    '<button type="submit">Go</button>'
                    "</form>"
                    "</body></html>"
                ),
            )
        return httpx.Response(404)

    res = asyncio.run(
        crawl_html_surface(
            "https://pygoat.test/",
            headers={"Cookie": "sessionid=secret_sess"},
            max_pages=10,
            max_depth=2,
            transport=httpx.MockTransport(handler),
        )
    )
    data = res["data"]
    assert "/logout" not in visited
    assert data["pages_visited"] == 2
    assert len(data["forms"]) == 1
    form = data["forms"][0]
    assert form["method"] == "POST"
    assert form["action_url"] == "https://pygoat.test/sql_lab"
    assert "query" in form["inputs"]
    assert form["hidden_fields"]["csrfmiddlewaretoken"] == "tok123"


def test_html_spider_respects_max_pages_limit() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        links = "".join(f'<a href="/p{i}">P{i}</a>' for i in range(20))
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            text=f"<html><body>{links}</body></html>",
        )

    res = asyncio.run(
        crawl_html_surface(
            "https://app.test/",
            max_pages=3,
            max_depth=2,
            transport=httpx.MockTransport(handler),
        )
    )
    assert res["data"]["pages_visited"] == 3
