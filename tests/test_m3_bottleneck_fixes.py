"""Regression tests for M3 validation bottlenecks (seed, CSRF, login 401, PUT/PATCH, 302)."""

from __future__ import annotations

from types import SimpleNamespace

from websecuritycheck.vertical.injection import (
    _extract_csrf_cookie,
    _normalize_form_method,
    _placeholder_value,
    _synthesize_seed_raw_request,
)


def test_placeholder_value_uses_loopback_for_network_fields() -> None:
    for name in ("address", "ip", "ip_address", "host", "hostname", "domain", "target_host"):
        assert _placeholder_value(name) == "127.0.0.1"
    assert _placeholder_value("email") == "user@example.com"
    assert _placeholder_value("user_id") == "1"


def test_extract_csrf_cookie_handles_case_and_whitespace() -> None:
    assert _extract_csrf_cookie({"cookie": "sessionid=abc; csrftoken=tok_123"}) == "tok_123"
    assert _extract_csrf_cookie({"Cookie": "csrftoken=tok_456; Path=/"}) == "tok_456"
    assert _extract_csrf_cookie({"Authorization": "Bearer xyz"}) is None
    assert _extract_csrf_cookie(None) is None


def test_synthesize_seed_raw_request_injects_csrf_for_form_and_preserves_target_param() -> None:
    ep = SimpleNamespace(
        endpoint_id="ep1", method="POST", url="http://localhost:8000/form", path="/form"
    )
    raw = _synthesize_seed_raw_request(
        ep,
        [],
        "username",
        "FORM",
        auth_headers={"Cookie": "sessionid=abc123; csrftoken=tok_xyz"},
    )
    assert raw is not None
    assert "X-CSRFToken: tok_xyz" in raw
    assert "csrfmiddlewaretoken=tok_xyz" in raw
    assert "username=test" in raw


def test_synthesize_seed_raw_request_does_not_overwrite_csrf_when_target_param() -> None:
    ep = SimpleNamespace(
        endpoint_id="ep1", method="POST", url="http://localhost:8000/form", path="/form"
    )
    raw = _synthesize_seed_raw_request(
        ep,
        [],
        "csrfmiddlewaretoken",
        "FORM",
        auth_headers={"Cookie": "csrftoken=tok_xyz"},
    )
    assert raw is not None
    assert "csrfmiddlewaretoken=test" in raw


def test_normalize_form_method_upgrades_get_form_to_post() -> None:
    handoff = {
        "resolved_target": {
            "endpoint": {"method": "GET", "url": "http://localhost:8000/cmd"},
            "input": {"parameter": "domain", "location": "FORM"},
        }
    }
    updated = _normalize_form_method(handoff)
    assert updated["resolved_target"]["endpoint"]["method"] == "POST"
    # Non-FORM GET remains GET
    query_handoff = {
        "resolved_target": {
            "endpoint": {"method": "GET", "url": "http://localhost:8000/search"},
            "input": {"parameter": "q", "location": "QUERY"},
        }
    }
    assert _normalize_form_method(query_handoff)["resolved_target"]["endpoint"]["method"] == "GET"


def test_is_auth_endpoint_path_matches_login_routes_only() -> None:
    from websecuritycheck.validation.http_baseline import _is_auth_endpoint_path

    assert _is_auth_endpoint_path("http://localhost:3000/rest/user/login") is True
    assert _is_auth_endpoint_path("http://localhost:8000/api/auth/signin") is True
    assert _is_auth_endpoint_path("http://localhost:8000/oauth/token") is True
    assert _is_auth_endpoint_path("http://localhost:3000/api/users") is False
    assert _is_auth_endpoint_path("http://localhost:3000/rest/products/search") is False


def test_baseline_ready_on_stable_401_for_login_endpoint_but_blocks_business_endpoint() -> None:
    import asyncio

    from websecuritycheck.validation.http_baseline import HttpBaselineAdapter
    from websecuritycheck.validation.models import HttpRequestCapabilityInput

    async def _probe_401(url: str, **kwargs):
        return {
            "data": {
                "status": 401,
                "redirects": [],
                "response_headers": {"content-type": "application/json"},
                "response_body_text": '{"error":"Invalid credentials"}',
                "response_body_size": 31,
                "artifact_manifests": [],
            }
        }

    adapter = HttpBaselineAdapter(
        authorized_scope=["http://localhost:3000"], probe_fn=_probe_401
    )
    login_out = asyncio.run(
        adapter.execute(
            HttpRequestCapabilityInput(
                target_url="http://localhost:3000/rest/user/login",
                method="POST",
                sample_count=2,
            )
        )
    )
    assert login_out.baseline_ready is True
    assert login_out.auth_failure_detected is False

    biz_out = asyncio.run(
        adapter.execute(
            HttpRequestCapabilityInput(
                target_url="http://localhost:3000/api/orders",
                method="GET",
                sample_count=2,
            )
        )
    )
    assert biz_out.baseline_ready is False
    assert biz_out.auth_failure_detected is True


def test_safe_http_input_accepts_put_and_patch_and_rejects_delete() -> None:
    import pytest
    from pydantic import ValidationError

    from websecuritycheck.domain.enums import InputLocation
    from websecuritycheck.validation.models import (
        SafeHttpVerifyCapabilityInput,
        SafeHttpVerifyMode,
    )

    for m in ("GET", "POST", "PUT", "PATCH"):
        inp = SafeHttpVerifyCapabilityInput(
            target_url="http://localhost:3000/items",
            method=m,
            parameter_name="id",
            parameter_location=InputLocation.JSON_BODY,
            verify_mode=SafeHttpVerifyMode.NOSQL_OPERATOR_DIFF,
            payload_candidates=["[$ne]=x"],
        )
        assert inp.method == m

    with pytest.raises(ValidationError):
        SafeHttpVerifyCapabilityInput(
            target_url="http://localhost:3000/items",
            method="DELETE",
            parameter_name="id",
            verify_mode=SafeHttpVerifyMode.NOSQL_OPERATOR_DIFF,
            payload_candidates=["[$ne]=x"],
        )


def test_safe_http_adapter_reports_auth_expired_on_login_redirect() -> None:
    import asyncio

    import httpx

    from websecuritycheck.domain.enums import InputLocation
    from websecuritycheck.domain.models import ExecutionPolicy, HttpExecutionPolicy
    from websecuritycheck.validation.models import (
        SafeHttpVerifyCapabilityInput,
        SafeHttpVerifyMode,
    )
    from websecuritycheck.validation.safe_http_verify_adapter import SafeHttpVerifyAdapter

    def _handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "/login/?next=/protected"})

    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["http://localhost:8000"],
        policy=ExecutionPolicy(http_policy=HttpExecutionPolicy(allowed_methods=["GET", "POST"])),
        transport=httpx.MockTransport(_handler),
    )
    out = asyncio.run(
        adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="http://localhost:8000/protected",
                method="POST",
                parameter_name="val",
                parameter_location=InputLocation.FORM,
                verify_mode=SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC,
                payload_candidates=["191*193"],
                expected_marker="36863",
            )
        )
    )
    assert out.error_code == "E_AUTH_EXPIRED"
    assert out.requests_sent == 1


def _mk_hyp(hid: str, cat, ep_id: str, inp_id: str, conf=None, rel=None):
    from websecuritycheck.domain.analysis_models import ConfidenceLevel, SinkRelationship

    return SimpleNamespace(
        hypothesis_id=hid,
        vulnerability_category=cat,
        target_endpoint_id=ep_id,
        input_ref=inp_id,
        confidence=conf or ConfidenceLevel.MEDIUM,
        sink_relationship=rel or SinkRelationship.STATIC_TAINT_FLOW_FOUND,
    )


def test_dedupe_hypotheses_collapses_same_endpoint_param_and_prefers_higher_confidence() -> None:
    from websecuritycheck.domain.analysis_models import (
        ConfidenceLevel,
        SinkRelationship,
        VulnerabilityCategory,
    )
    from websecuritycheck.vertical.injection import _dedupe_hypotheses

    ep = SimpleNamespace(endpoint_id="ep1", method="POST", path="/cmd_lab")
    inp = SimpleNamespace(input_id="in1", parameter_name="domain", location="FORM")
    env = SimpleNamespace(output=SimpleNamespace(inputs=[inp]))
    req = SimpleNamespace(target_model=SimpleNamespace(endpoints=[ep]))

    h_low = _mk_hyp(
        "H1",
        VulnerabilityCategory.OS_COMMAND_INJECTION,
        "ep1",
        "in1",
        ConfidenceLevel.LOW,
        SinkRelationship.STATIC_TAINT_FLOW_FOUND,
    )
    h_high = _mk_hyp(
        "H2",
        VulnerabilityCategory.OS_COMMAND_INJECTION,
        "ep1",
        "in1",
        ConfidenceLevel.HIGH,
        SinkRelationship.STATIC_TAINT_FLOW_FOUND,
    )
    result = _dedupe_hypotheses([h_low, h_high], env, req)
    assert [h.hypothesis_id for h in result] == ["H2"]


def test_dedupe_hypotheses_keeps_distinct_params_locations_and_categories() -> None:
    from websecuritycheck.domain.analysis_models import VulnerabilityCategory
    from websecuritycheck.vertical.injection import _dedupe_hypotheses

    ep = SimpleNamespace(endpoint_id="ep1", method="POST", path="/cmd_lab")
    in_domain = SimpleNamespace(input_id="in1", parameter_name="domain", location="FORM")
    in_os = SimpleNamespace(input_id="in2", parameter_name="os", location="FORM")
    in_query = SimpleNamespace(input_id="in3", parameter_name="domain", location="QUERY")
    env = SimpleNamespace(output=SimpleNamespace(inputs=[in_domain, in_os, in_query]))
    req = SimpleNamespace(target_model=SimpleNamespace(endpoints=[ep]))

    hyps = [
        _mk_hyp("H1", VulnerabilityCategory.OS_COMMAND_INJECTION, "ep1", "in1"),
        _mk_hyp("H2", VulnerabilityCategory.OS_COMMAND_INJECTION, "ep1", "in2"),
        _mk_hyp("H3", VulnerabilityCategory.OS_COMMAND_INJECTION, "ep1", "in3"),
        _mk_hyp("H4", VulnerabilityCategory.CODE_INJECTION, "ep1", "in1"),
    ]
    result = _dedupe_hypotheses(hyps, env, req)
    assert [h.hypothesis_id for h in result] == ["H1", "H2", "H3", "H4"]


def test_dedupe_hypotheses_normalizes_get_form_to_post_and_handles_missing_refs() -> None:
    from websecuritycheck.domain.analysis_models import VulnerabilityCategory
    from websecuritycheck.vertical.injection import _dedupe_hypotheses

    ep_get = SimpleNamespace(endpoint_id="ep_g", method="GET", path="/cmd_lab")
    ep_post = SimpleNamespace(endpoint_id="ep_p", method="POST", path="/cmd_lab")
    inp = SimpleNamespace(input_id="in1", parameter_name="domain", location="FORM")
    env = SimpleNamespace(output=SimpleNamespace(inputs=[inp]))
    req = SimpleNamespace(target_model=SimpleNamespace(endpoints=[ep_get, ep_post]))

    h_get = _mk_hyp("H1", VulnerabilityCategory.OS_COMMAND_INJECTION, "ep_g", "in1")
    h_post = _mk_hyp("H2", VulnerabilityCategory.OS_COMMAND_INJECTION, "ep_p", "in1")
    h_orphan = _mk_hyp("H3", VulnerabilityCategory.SQL_INJECTION, "missing_ep", "missing_in")
    result = _dedupe_hypotheses([h_get, h_post, h_orphan], env, req)
    assert [h.hypothesis_id for h in result] == ["H1", "H3"]


def test_parse_scope_rejects_missing_scheme_cleanly() -> None:
    import pytest

    from websecuritycheck.__main__ import _parse_scope

    with pytest.raises(SystemExit, match="invalid --scope"):
        _parse_scope(["host.docker.internal"])
    assert _parse_scope(["http://host.docker.internal:9090"]) == [
        "http://host.docker.internal:9090"
    ]


def test_is_auth_endpoint_path_rejects_non_auth_token_routes_and_accepts_login_php() -> None:
    from websecuritycheck.validation.http_baseline import _is_auth_endpoint_path

    assert _is_auth_endpoint_path("http://localhost:8000/login.php") is True
    assert _is_auth_endpoint_path("http://localhost:8000/sign_in") is True
    assert _is_auth_endpoint_path("http://localhost:8000/api/users/token") is False
    assert _is_auth_endpoint_path("http://localhost:8000/api/oauth/apps") is False


def test_dedupe_hypotheses_normalizes_trailing_slash() -> None:
    from websecuritycheck.domain.analysis_models import VulnerabilityCategory
    from websecuritycheck.vertical.injection import _dedupe_hypotheses

    ep1 = SimpleNamespace(endpoint_id="ep1", method="POST", path="/cmd_lab")
    ep2 = SimpleNamespace(endpoint_id="ep2", method="POST", path="/cmd_lab/")
    inp = SimpleNamespace(input_id="in1", parameter_name="domain", location="FORM")
    env = SimpleNamespace(output=SimpleNamespace(inputs=[inp]))
    req = SimpleNamespace(target_model=SimpleNamespace(endpoints=[ep1, ep2]))

    h1 = _mk_hyp("H1", VulnerabilityCategory.OS_COMMAND_INJECTION, "ep1", "in1")
    h2 = _mk_hyp("H2", VulnerabilityCategory.OS_COMMAND_INJECTION, "ep2", "in1")
    assert [h.hypothesis_id for h in _dedupe_hypotheses([h1, h2], env, req)] == ["H1"]


def test_safe_http_adapter_executes_put_and_patch_end_to_end() -> None:
    import asyncio

    import httpx

    from websecuritycheck.domain.enums import InputLocation
    from websecuritycheck.domain.models import ExecutionPolicy, HttpExecutionPolicy
    from websecuritycheck.validation.models import (
        SafeHttpVerifyCapabilityInput,
        SafeHttpVerifyMode,
    )
    from websecuritycheck.validation.safe_http_verify_adapter import SafeHttpVerifyAdapter

    seen_methods: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        seen_methods.append(req.method)
        return httpx.Response(200, json={"items": [1]})

    adapter = SafeHttpVerifyAdapter(
        authorized_scope=["http://localhost:3000"],
        policy=ExecutionPolicy(
            http_policy=HttpExecutionPolicy(allowed_methods=["GET", "POST", "PUT", "PATCH"])
        ),
        transport=httpx.MockTransport(_handler),
    )
    for m in ("PUT", "PATCH"):
        out = asyncio.run(
            adapter.execute(
                SafeHttpVerifyCapabilityInput(
                    target_url="http://localhost:3000/items",
                    method=m,
                    parameter_name="id",
                    parameter_location=InputLocation.JSON_BODY,
                    verify_mode=SafeHttpVerifyMode.NOSQL_OPERATOR_DIFF,
                    payload_candidates=["[$ne]=x"],
                )
            )
        )
        assert out.error_code is None
    assert "PUT" in seen_methods and "PATCH" in seen_methods
