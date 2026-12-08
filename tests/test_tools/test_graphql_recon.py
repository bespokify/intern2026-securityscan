"""Unit tests for opt-in read-only GraphQL introspection extractor."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.recon.graphql import (
    INTROSPECTION_QUERY,
    introspect_graphql,
    parse_graphql_introspection,
)


def _sample_schema_payload() -> dict:
    return {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {
                        "kind": "OBJECT",
                        "name": "Query",
                        "fields": [
                            {
                                "name": "searchProducts",
                                "args": [
                                    {
                                        "name": "q",
                                        "type": {
                                            "kind": "SCALAR",
                                            "name": "String",
                                            "ofType": None,
                                        },
                                    },
                                    {
                                        "name": "limit",
                                        "type": {"kind": "SCALAR", "name": "Int", "ofType": None},
                                    },
                                ],
                            }
                        ],
                    },
                    {
                        "kind": "OBJECT",
                        "name": "Mutation",
                        "fields": [
                            {
                                "name": "updateProfile",
                                "args": [
                                    {
                                        "name": "bio",
                                        "type": {
                                            "kind": "NON_NULL",
                                            "name": None,
                                            "ofType": {
                                                "kind": "SCALAR",
                                                "name": "String",
                                                "ofType": None,
                                            },
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                ],
            }
        }
    }


def test_parse_graphql_introspection_extracts_query_and_mutation_args() -> None:
    endpoints = parse_graphql_introspection(
        _sample_schema_payload(),
        endpoint_url="http://127.0.0.1:3000/graphql",
    )
    assert len(endpoints) == 2
    assert all(ep["method"] == "POST" for ep in endpoints)
    assert all(ep["path"] == "/graphql" for ep in endpoints)
    assert all(ep["origin"] == "http://127.0.0.1:3000" for ep in endpoints)

    by_op = {ep["operation_name"]: ep for ep in endpoints}
    assert "searchProducts" in by_op
    assert by_op["searchProducts"]["operation_type"] == "query"
    search_params = {p["name"]: p for p in by_op["searchProducts"]["parameters"]}
    assert set(search_params) == {"q", "limit"}
    assert search_params["q"]["location"] == "JSON_BODY"
    assert search_params["q"]["data_type"] == "String"
    assert search_params["limit"]["data_type"] == "Int"

    assert "updateProfile" in by_op
    assert by_op["updateProfile"]["operation_type"] == "mutation"
    bio_param = by_op["updateProfile"]["parameters"][0]
    assert bio_param["name"] == "bio"
    assert bio_param["location"] == "JSON_BODY"
    assert bio_param["data_type"] == "String"
    assert bio_param["required"] is True


def test_introspect_graphql_sends_readonly_query_and_parses_schema() -> None:
    captured_requests: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_requests.append((request.method, body))
        return httpx.Response(200, json=_sample_schema_payload())

    result = asyncio.run(
        introspect_graphql(
            "http://127.0.0.1:3000/graphql",
            transport=httpx.MockTransport(handler),
        )
    )

    assert len(captured_requests) == 1
    method, body = captured_requests[0]
    assert method == "POST"
    assert body["query"] == INTROSPECTION_QUERY
    assert "__schema" in body["query"]
    assert "mutation " not in body["query"].lower()

    assert result["truncated"] is False
    data = result["data"]
    assert data["origin"] == "http://127.0.0.1:3000"
    assert data["path"] == "/graphql"
    assert len(data["endpoints"]) == 2
    assert isinstance(data["artifact_manifests"], list)


@pytest.mark.parametrize(
    ("status_code", "response_kwargs"),
    [
        (
            404,
            {
                "text": "<html><body>Not Found</body></html>",
                "headers": {"content-type": "text/html"},
            },
        ),
        (400, {"text": "Bad Request", "headers": {"content-type": "text/plain"}}),
        (200, {"json": {"errors": [{"message": "Introspection is disabled"}]}}),
        (200, {"text": "<html>Not JSON</html>", "headers": {"content-type": "text/html"}}),
    ],
)
def test_introspect_graphql_fails_softly_on_errors_and_disabled_introspection(
    status_code: int,
    response_kwargs: dict,
) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, **response_kwargs)

    result = asyncio.run(
        introspect_graphql(
            "http://127.0.0.1:3000/graphql",
            transport=httpx.MockTransport(handler),
        )
    )
    assert result["truncated"] is False
    assert result["data"]["endpoints"] == []
    assert result["data"]["warnings"]


def test_introspect_graphql_validates_headers_against_crlf() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_sample_schema_payload())

    with pytest.raises(ToolError) as exc_info:
        asyncio.run(
            introspect_graphql(
                "http://127.0.0.1:3000/graphql",
                headers={"X-Token": "abc\r\nEvil: 1"},
                transport=httpx.MockTransport(handler),
            )
        )
    assert exc_info.value.code == "E_INVALID_ARGUMENT"
