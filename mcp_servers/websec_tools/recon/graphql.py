"""Opt-in read-only GraphQL introspection surface extractor (Layer 6)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from .._headers import validate_http_headers
from .._http import read_bounded_stream
from .._urls import normalize_path, origin_identity
from ..errors import ToolError, envelope, safe_message
from ..probes import _validate_target

DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024

INTROSPECTION_QUERY = """query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    types {
      kind
      name
      fields {
        name
        args {
          name
          type {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
                ofType {
                  kind
                  name
                }
              }
            }
          }
        }
      }
    }
  }
}"""


def _canonical_origin(url: str) -> str:
    identity = origin_identity(url)
    if identity is None:
        return ""
    scheme, host, port = identity
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    is_default = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    netloc = host if is_default else f"{host}:{port}"
    return urlunsplit((scheme, netloc, "", "", ""))


def _unwrap_type(type_ref: Any) -> tuple[str | None, bool]:
    """Return `(scalar_or_named_type, is_required)` from a GraphQL introspection type ref."""
    if not isinstance(type_ref, Mapping):
        return None, False
    is_required = str(type_ref.get("kind") or "").upper() == "NON_NULL"
    current: Any = type_ref
    for _ in range(10):
        if not isinstance(current, Mapping):
            break
        name = current.get("name")
        if isinstance(name, str) and name:
            return name, is_required
        current = current.get("ofType")
    return None, is_required


def _extract_schema(payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
    if isinstance(payload.get("__schema"), Mapping):
        return payload["__schema"]
    data = payload.get("data")
    if isinstance(data, Mapping) and isinstance(data.get("__schema"), Mapping):
        return data["__schema"]
    return None


def parse_graphql_introspection(
    payload: Mapping[str, Any],
    *,
    endpoint_url: str,
) -> list[dict[str, Any]]:
    """Parse a GraphQL `__schema` introspection payload into endpoint/parameter entries."""
    if not isinstance(payload, Mapping):
        return []
    schema = _extract_schema(payload)
    if schema is None:
        return []

    origin = _canonical_origin(endpoint_url)
    parsed = urlsplit(endpoint_url)
    path = normalize_path(parsed.path or "/graphql")

    types_by_name: dict[str, Mapping[str, Any]] = {}
    raw_types = schema.get("types")
    if isinstance(raw_types, list):
        for type_entry in raw_types:
            if isinstance(type_entry, Mapping) and isinstance(type_entry.get("name"), str):
                types_by_name[type_entry["name"]] = type_entry

    root_specs: list[tuple[str, Any]] = [
        ("query", schema.get("queryType")),
        ("mutation", schema.get("mutationType")),
    ]

    endpoints: list[dict[str, Any]] = []
    for op_type, root_ref in root_specs:
        if not isinstance(root_ref, Mapping):
            continue
        fields = root_ref.get("fields")
        if not isinstance(fields, list):
            root_name = root_ref.get("name")
            if isinstance(root_name, str) and root_name in types_by_name:
                fields = types_by_name[root_name].get("fields")
        if not isinstance(fields, list):
            continue

        for field in fields:
            if not isinstance(field, Mapping):
                continue
            field_name = field.get("name")
            if not isinstance(field_name, str) or not field_name or field_name.startswith("__"):
                continue

            params: list[dict[str, Any]] = []
            raw_args = field.get("args")
            if isinstance(raw_args, list):
                for arg in raw_args:
                    if not isinstance(arg, Mapping):
                        continue
                    arg_name = arg.get("name")
                    if not isinstance(arg_name, str) or not arg_name.strip():
                        continue
                    data_type, is_required = _unwrap_type(arg.get("type"))
                    params.append(
                        {
                            "name": arg_name.strip(),
                            "location": "JSON_BODY",
                            "data_type": data_type,
                            "required": is_required,
                        }
                    )
            params.sort(key=lambda item: item["name"])

            endpoints.append(
                {
                    "url": endpoint_url,
                    "origin": origin,
                    "path": path,
                    "method": "POST",
                    "operation_type": op_type,
                    "operation_name": field_name,
                    "request_content_type": "application/json",
                    "parameters": params,
                }
            )

    endpoints.sort(key=lambda item: (item["operation_type"], item["operation_name"]))
    return endpoints


def _error_messages(payload: Mapping[str, Any]) -> list[str]:
    errors = payload.get("errors")
    if not isinstance(errors, list):
        return []
    messages: list[str] = []
    for item in errors[:5]:
        if isinstance(item, Mapping) and isinstance(item.get("message"), str):
            messages.append(item["message"].strip()[:200])
    return messages


async def introspect_graphql(
    endpoint_url: str,
    *,
    headers: Mapping[str, str] | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Send a single read-only `__schema` GraphQL introspection query and parse the surface."""
    _validate_target(endpoint_url)
    validated_headers = validate_http_headers(headers, label="request headers")
    if timeout_seconds <= 0:
        raise ToolError("E_INVALID_ARGUMENT", "timeout_seconds must be positive")

    origin = _canonical_origin(endpoint_url)
    path = normalize_path(urlsplit(endpoint_url).path or "/graphql")
    request_headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    if validated_headers:
        request_headers.update(validated_headers)

    warnings: list[str] = []
    endpoints: list[dict[str, Any]] = []
    truncated = False

    async with httpx.AsyncClient(
        timeout=timeout_seconds,
        follow_redirects=False,
        transport=transport,
    ) as client:
        try:
            async with client.stream(
                "POST",
                endpoint_url,
                json={"query": INTROSPECTION_QUERY},
                headers=request_headers,
            ) as response:
                status_code = response.status_code
                body_bytes, stream_truncated = await read_bounded_stream(
                    response, MAX_RESPONSE_BYTES
                )
        except httpx.HTTPError as exc:
            warnings.append(f"GraphQL introspection request failed: {safe_message(exc)}")
            return envelope(
                f"GraphQL introspection failed softly on {endpoint_url}",
                {
                    "endpoint_url": endpoint_url,
                    "origin": origin,
                    "path": path,
                    "endpoints": [],
                    "warnings": warnings,
                    "artifact_manifests": [],
                },
                truncated=False,
            )

    if status_code < 200 or status_code >= 300:
        warnings.append(f"GraphQL endpoint returned HTTP {status_code}")
    elif stream_truncated:
        truncated = True
        warnings.append("GraphQL introspection response exceeded size limit")
    else:
        try:
            parsed_json = json.loads(body_bytes.decode("utf-8", errors="replace"))
        except ValueError:
            warnings.append("GraphQL endpoint returned non-JSON response")
            parsed_json = None

        if isinstance(parsed_json, Mapping):
            endpoints = parse_graphql_introspection(parsed_json, endpoint_url=endpoint_url)
            if not endpoints:
                err_msgs = _error_messages(parsed_json)
                if err_msgs:
                    warnings.append(f"GraphQL introspection errors: {'; '.join(err_msgs)}")
                else:
                    warnings.append("GraphQL introspection returned no schema operations")
        elif parsed_json is not None:
            warnings.append("GraphQL endpoint returned unexpected JSON root")

    manifest_payload = json.dumps(
        {
            "endpoint_url": endpoint_url,
            "origin": origin,
            "path": path,
            "operation_count": len(endpoints),
            "warnings": warnings,
        },
        sort_keys=True,
    )
    digest = hashlib.sha256(manifest_payload.encode("utf-8")).hexdigest()[:16]
    artifact_manifests = [
        {
            "artifact_ref": f"graphql-introspection-{digest}",
            "artifact_type": "TOOL_RAW_OUTPUT",
            "content": manifest_payload,
            "media_type": "application/json",
            "redaction_applied": True,
        }
    ]

    data: dict[str, Any] = {
        "endpoint_url": endpoint_url,
        "origin": origin,
        "path": path,
        "endpoints": endpoints,
        "warnings": warnings,
        "artifact_manifests": artifact_manifests,
    }
    return envelope(
        f"Introspected {len(endpoints)} GraphQL operation(s) from {endpoint_url}",
        data,
        truncated=truncated,
    )


__all__ = ["INTROSPECTION_QUERY", "introspect_graphql", "parse_graphql_introspection"]
