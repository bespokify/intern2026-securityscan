"""Task 5 TDD tests: Playwright lifecycle/isolation & Module 3 policy/verifier invariants."""

from __future__ import annotations

import asyncio
import sys
import types
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from mcp_servers.websec_tools.errors import ToolError, envelope
from mcp_servers.websec_tools.recon import browser as l6_browser
from mcp_servers.websec_tools.validation import playwright_xss as l6_playwright_xss
from websecuritycheck.domain.enums import CapabilityType, InputLocation
from websecuritycheck.domain.models import (
    BrowserExecutionPolicy,
    ExecutionPolicy,
    HttpExecutionPolicy,
)
from websecuritycheck.validation import (
    CapabilityExecutionStatus,
    DalfoxDetectionAdapter,
    DetectionStatus,
    HttpBaselineAdapter,
    HttpRequestCapabilityInput,
    HttpRequestCapabilityOutput,
    InMemoryRequestMaterializer,
    PlaywrightXssAdapter,
    ResolvedAuthContext,
    SafeHttpProof,
    SafeHttpVerifyAdapter,
    SafeHttpVerifyCapabilityInput,
    SafeHttpVerifyCapabilityOutput,
    SafeHttpVerifyMode,
    UnauthAccessAdapter,
    UnauthAccessCapabilityInput,
    UnauthAccessMode,
    UnauthAccessProof,
    ValidationOutcome,
    ValidationPlanExecutor,
    XssDetectionCapabilityInput,
)
from websecuritycheck.validation._outcomes import (
    REFINEMENT_BLOCKED_STOPS,
    resolve_final_outcome,
)
from websecuritycheck.validation._policy import check_scope_and_policy
from websecuritycheck.validation.models import BrowserInteractionCapabilityInput
from websecuritycheck.validation.verifier import (
    verify_safe_http_proofs,
    verify_unauth_access_proofs,
)


def test_split_cookie_header_handles_none_and_strips_userinfo() -> None:
    assert l6_browser._split_cookie_header_for_playwright("http://127.0.0.1:3000", None) == (
        {},
        [],
    )
    assert l6_browser._split_cookie_header_for_playwright("http://127.0.0.1:3000", {}) == (
        {},
        [],
    )
    clean_headers, cookies = l6_browser._split_cookie_header_for_playwright(
        "http://user:secret@127.0.0.1:3000/app",
        {"Cookie": "sid=abc", "X-Env": "dev"},
    )
    assert clean_headers == {"X-Env": "dev"}
    assert cookies == [{"name": "sid", "value": "abc", "url": "http://127.0.0.1:3000"}]


def test_browser_recorder_caps_events_and_redirects_and_redacts_storage_error() -> None:
    rec = l6_browser._NetworkRecorder("http://127.0.0.1:3000", [], request_budget=5000)

    async def _populate() -> None:
        for i in range(l6_browser.MAX_EVENTS + 15):
            req = SimpleNamespace(
                url=f"http://127.0.0.1:3000/item/{i}?token=sec{i}",
                method="GET",
                resource_type="fetch",
                post_data=None,
            )

            async def _hdrs() -> dict[str, str]:
                return {}

            req.all_headers = _hdrs

            class _Route:
                def __init__(self, r: Any) -> None:
                    self.request = r

                async def continue_(self) -> None:
                    return None

                async def abort(self) -> None:
                    return None

            await rec.route_handler(_Route(req))

            class _Resp:
                url = req.url
                status = 302
                request = req
                _idx = i

                async def all_headers(self) -> dict[str, str]:
                    return {
                        "location": f"http://127.0.0.1:3000/next/{self._idx}?api_key=k{self._idx}"
                    }

            await rec.response_handler(_Resp())

    asyncio.run(_populate())
    assert len(rec.events) == l6_browser.MAX_EVENTS
    assert len(rec.redirects) == l6_browser.MAX_EVENTS
    assert "sec0" not in rec.events[0]["url"]
    assert "k0" not in rec.redirects[0]["to_url"]

    with pytest.raises(ToolError) as exc:
        l6_browser._validate_explore_args(
            "http://127.0.0.1:3000",
            [],
            None,
            [],
            1,
            1,
            10,
            storage_state_path="/secret/path/state.json",
        )
    assert "/secret/path/state.json" not in str(exc.value)


def test_playwright_xss_cleans_up_on_setup_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[str] = []

    class _Browser:
        def __init__(self, fail_context: bool) -> None:
            self._fail_context = fail_context

        async def new_context(self, **kwargs: Any) -> Any:
            events.append("new_context")
            if self._fail_context:
                raise RuntimeError("context boom")
            return None

        async def close(self) -> None:
            events.append("browser.close")

    class _Playwright:
        def __init__(self, fail_context: bool) -> None:
            self.chromium = SimpleNamespace(
                launch=self._launch,
            )
            self._fail_context = fail_context

        async def _launch(self, **kwargs: Any) -> _Browser:
            events.append("launch")
            return _Browser(self._fail_context)

        async def stop(self) -> None:
            events.append("playwright.stop")

    class _Starter:
        def __init__(self, fail_context: bool) -> None:
            self._fail_context = fail_context

        async def start(self) -> _Playwright:
            return _Playwright(self._fail_context)

    fake_pw_mod = types.ModuleType("playwright")
    fake_async_api = types.ModuleType("playwright.async_api")
    fake_async_api.async_playwright = lambda: _Starter(fail_context=False)  # type: ignore[attr-defined]
    fake_pw_mod.async_api = fake_async_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", fake_pw_mod)
    monkeypatch.setitem(sys.modules, "playwright.async_api", fake_async_api)

    def _bad_proxy() -> dict[str, str]:
        raise ToolError("E_INVALID_ARGUMENT", "bad proxy")

    monkeypatch.setattr(l6_playwright_xss, "_trusted_proxy", _bad_proxy)

    with pytest.raises(ToolError) as exc1:
        asyncio.run(
            l6_playwright_xss.verify_xss_browser(
                "http://127.0.0.1:3000/search",
                "q",
                canary_token="wsc_setup_0001",
            )
        )
    assert exc1.value.code == "E_INVALID_ARGUMENT"
    assert "browser.close" in events
    assert "playwright.stop" in events

    events.clear()
    monkeypatch.setattr(l6_playwright_xss, "_trusted_proxy", lambda: None)
    fake_async_api.async_playwright = lambda: _Starter(fail_context=True)  # type: ignore[attr-defined]

    with pytest.raises(ToolError) as exc2:
        asyncio.run(
            l6_playwright_xss.verify_xss_browser(
                "http://127.0.0.1:3000/search",
                "q",
                canary_token="wsc_setup_0002",
            )
        )
    assert exc2.value.code == "E_TOOL_FAILED"
    assert "browser.close" in events
    assert "playwright.stop" in events


def test_playwright_xss_isolation_dom_escape_no_doc_click_timeouts_and_redaction() -> None:
    captured_context_kwargs: dict[str, Any] = {}
    recorded_evals: list[str] = []
    call_order: list[str] = []
    context_route_attached = False
    page_route_attached = False
    ws_route_attached = False
    ws_closed = False

    class _Dialog:
        message = "wsc_iso_1234"

        async def dismiss(self) -> None:
            try:
                await asyncio.sleep(10)
            except asyncio.CancelledError:
                call_order.append("dialog_cancelled")
                raise

    class _Locator:
        @property
        def first(self) -> _Locator:
            return self

        async def count(self) -> int:
            return 0

    class _Page:
        def __init__(self) -> None:
            self.handlers: dict[str, list[Any]] = {}

        def on(self, event: str, fn: Any) -> None:
            self.handlers.setdefault(event, []).append(fn)

        async def route(self, pattern: str, fn: Any) -> None:
            nonlocal page_route_attached
            page_route_attached = True

        async def goto(self, url: str, **kwargs: Any) -> None:
            for fn in self.handlers.get("dialog", []):
                fn(_Dialog())

        async def wait_for_load_state(self, state: str, **kwargs: Any) -> None:
            return None

        def locator(self, selector: str) -> _Locator:
            return _Locator()

        async def evaluate(self, expression: str, *args: Any) -> Any:
            recorded_evals.append(expression)
            if "window.__websecExecutions" in expression:
                return {"executions": [], "cspBlocked": False, "cspViolations": []}
            return True

        async def content(self) -> str:
            return "<html><body>ok</body></html>"

    class _Context:
        def __init__(self, page: _Page) -> None:
            self._page = page

        async def add_init_script(self, script: str) -> None:
            return None

        async def route(self, pattern: str, fn: Any) -> None:
            nonlocal context_route_attached
            context_route_attached = True

        async def route_web_socket(self, pattern: str, fn: Any) -> None:
            nonlocal ws_route_attached, ws_closed
            ws_route_attached = True

            class _Ws:
                url = "wss://evil.example/ws"

                async def close(self) -> None:
                    nonlocal ws_closed
                    ws_closed = True

                def connect_to_server(self) -> None:
                    raise AssertionError("cross-origin WS must not connect")

            await fn(_Ws())

        async def new_page(self) -> _Page:
            return self._page

        async def close(self) -> None:
            call_order.append("context.close")

    page = _Page()

    class _Browser:
        async def new_context(self, **kwargs: Any) -> _Context:
            captured_context_kwargs.update(kwargs)
            return _Context(page)

        async def close(self) -> None:
            call_order.append("browser.close")

    class _Playwright:
        def __init__(self) -> None:
            self.chromium = SimpleNamespace(launch=self._launch)

        async def _launch(self, **kwargs: Any) -> _Browser:
            return _Browser()

        async def stop(self) -> None:
            return None

    async def _factory() -> _Playwright:
        return _Playwright()

    res = asyncio.run(
        l6_playwright_xss.verify_xss_browser(
            "http://127.0.0.1:3000/app?token=supersecret123",
            "field.name[0]",
            parameter_location="DOM",
            canary_token="wsc_iso_1234",
            playwright_factory=_factory,
        )
    )
    data = res["data"]
    assert captured_context_kwargs["service_workers"] == "block"
    assert captured_context_kwargs["accept_downloads"] is False
    assert context_route_attached is True
    assert page_route_attached is False
    assert ws_route_attached is True
    assert ws_closed is True
    assert "supersecret123" not in data["target"]
    assert "[REDACTED]" in data["target"]
    assert data["blocked_cross_origin_count"] >= 1
    assert any("CSS.escape" in expr for expr in recorded_evals)
    assert not any("|| document" in expr for expr in recorded_evals)
    assert call_order.index("dialog_cancelled") < call_order.index("context.close")


def test_playwright_xss_wraps_evaluate_and_content_in_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _make_factory(slow_content_only: bool) -> Any:
        class _SlowPage:
            def on(self, event: str, fn: Any) -> None:
                return None

            async def goto(self, url: str, **kwargs: Any) -> None:
                return None

            async def evaluate(self, expression: str, *args: Any) -> Any:
                if not slow_content_only:
                    await asyncio.sleep(20)
                return {"executions": [], "cspBlocked": False, "cspViolations": []}

            async def content(self) -> str:
                await asyncio.sleep(20)
                return "<html></html>"

        class _Context:
            async def add_init_script(self, script: str) -> None:
                return None

            async def route(self, pattern: str, fn: Any) -> None:
                return None

            async def new_page(self) -> _SlowPage:
                return _SlowPage()

            async def close(self) -> None:
                return None

        class _Browser:
            async def new_context(self, **kwargs: Any) -> _Context:
                return _Context()

            async def close(self) -> None:
                return None

        class _Playwright:
            def __init__(self) -> None:
                self.chromium = SimpleNamespace(launch=self._launch)

            async def _launch(self, **kwargs: Any) -> _Browser:
                return _Browser()

            async def stop(self) -> None:
                return None

        async def _factory() -> _Playwright:
            return _Playwright()

        return _factory

    # Make wait_for time out quickly without waiting 5s
    real_wait_for = l6_playwright_xss.asyncio.wait_for

    async def _fast_wait_for(coro: Any, timeout: float | None = None) -> Any:
        return await real_wait_for(coro, timeout=0.05)

    monkeypatch.setattr(l6_playwright_xss.asyncio, "wait_for", _fast_wait_for)
    with pytest.raises(ToolError) as exc_eval:
        asyncio.run(
            l6_playwright_xss.verify_xss_browser(
                "http://127.0.0.1:3000/search",
                "q",
                parameter_location="QUERY",
                canary_token="wsc_slow_1234",
                timeout_seconds=5.0,
                playwright_factory=_make_factory(slow_content_only=False),
            )
        )
    assert exc_eval.value.code == "E_TIMEOUT"

    with pytest.raises(ToolError) as exc_content:
        asyncio.run(
            l6_playwright_xss.verify_xss_browser(
                "http://127.0.0.1:3000/search",
                "q",
                parameter_location="QUERY",
                canary_token="wsc_slow_5678",
                timeout_seconds=5.0,
                playwright_factory=_make_factory(slow_content_only=True),
            )
        )
    assert exc_content.value.code == "E_TIMEOUT"


def test_policy_blocked_outcome_and_refinement_stops() -> None:
    assert "E_POLICY_BLOCKED" in REFINEMENT_BLOCKED_STOPS
    ctx = SimpleNamespace(
        confirmed_techniques=[],
        all_proofs=[],
        error_codes=["E_POLICY_BLOCKED"],
        stop_reason="E_POLICY_BLOCKED",
        heuristic_seen=False,
        xss_heuristic_unresolved=False,
        case_results=[],
        capabilities_executed=0,
    )
    assert resolve_final_outcome(ctx) == ValidationOutcome.POLICY_BLOCKED

    policy = ExecutionPolicy(
        allowed_capabilities=[CapabilityType.HTTP_REQUEST],
        browser_policy=BrowserExecutionPolicy(enabled=True),
    )
    assert (
        check_scope_and_policy(
            "https://app.test/",
            authorized_scope=["https://app.test"],
            policy=policy,
            capability_type=CapabilityType.BROWSER_INTERACTION,
        )
        == "E_POLICY_BLOCKED"
    )


def test_executor_clamps_cap_args_max_requests_and_sample_count() -> None:
    seen_sample_counts: list[int] = []
    seen_safe_max: list[int] = []

    class _FakeHttp:
        async def execute(self, req: HttpRequestCapabilityInput) -> HttpRequestCapabilityOutput:
            seen_sample_counts.append(req.sample_count)
            return HttpRequestCapabilityOutput(
                execution_status=CapabilityExecutionStatus.COMPLETED,
                http_status=200,
                reachable=True,
                auth_failure_detected=False,
                rate_limited=False,
                waf_or_filter_detected=False,
                target_stable=True,
                baseline_ready=True,
                artifact_refs=["art-base-1"],
                error_code=None,
            )

    class _FakeSafe:
        async def execute(self, req: SafeHttpVerifyCapabilityInput) -> Any:
            seen_safe_max.append(req.max_requests)
            return SafeHttpVerifyCapabilityOutput(
                execution_status=CapabilityExecutionStatus.COMPLETED,
                detection_status=DetectionStatus.NOT_DETECTED,
                verify_mode=req.verify_mode,
                requests_sent=1,
            )

    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        http_adapter=_FakeHttp(),  # type: ignore[arg-type]
        safe_http_adapter=_FakeSafe(),  # type: ignore[arg-type]
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-CLAMP-1",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 20},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "baseline",
                    "capability_id": "HTTP_REQUEST",
                    "dependencies": [],
                    "stop_conditions": [],
                    "max_requests": 1,
                    "capability_arguments": {"sample_count": 3},
                },
                {
                    "test_case_id": "TC-002",
                    "tactic_step_ref": "probe",
                    "capability_id": "SAFE_HTTP_VERIFY",
                    "dependencies": ["TC-001"],
                    "stop_conditions": [],
                    "max_requests": 2,
                    "capability_arguments": {
                        "verify_mode": "SSTI_ARITHMETIC",
                        "payload_candidates": ["{{137*73}}"],
                        "expected_marker": "10001",
                        "max_requests": 10,
                    },
                },
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/render", "method": "GET"},
            "input": {"parameter": "tpl", "location": "QUERY"},
        },
    }
    asyncio.run(executor.execute_handoff(handoff))
    assert seen_sample_counts == [1]
    assert seen_safe_max == [2]

    # Negative cap_args must clamp to >= 1, not bypass
    seen_sample_counts.clear()
    seen_safe_max.clear()
    handoff["plan"]["test_cases"][0]["capability_arguments"]["sample_count"] = -5
    handoff["plan"]["test_cases"][1]["capability_arguments"]["max_requests"] = -3
    asyncio.run(executor.execute_handoff(handoff))
    assert seen_sample_counts == [1]
    assert seen_safe_max == [1]


def test_playwright_adapter_fails_closed_when_browser_policy_disabled() -> None:
    called = False

    async def _never_called(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return envelope("ok", {})

    adapter = PlaywrightXssAdapter(
        authorized_scope=["https://app.test"],
        policy=ExecutionPolicy(browser_policy=BrowserExecutionPolicy(enabled=False)),
        verify_fn=_never_called,
    )
    out = asyncio.run(
        adapter.execute(
            BrowserInteractionCapabilityInput(
                target_url="https://app.test/search",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                canary_token="wsc_policy_1234",
            )
        )
    )
    assert out.execution_status == CapabilityExecutionStatus.FAILED
    assert out.error_code == "E_POLICY_BLOCKED"
    assert called is False


def test_http_adapters_enforce_timeout_bounded_stream_and_verifier_artifacts() -> None:
    seen_timeout: list[float] = []

    async def _probe(
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if timeout_seconds is not None:
            seen_timeout.append(timeout_seconds)
        return envelope(
            "ok",
            {
                "status": 200,
                "response_headers": {"content-type": "text/plain"},
                "response_body_size": 2,
                "response_body_text": "ok",
                "artifact_manifests": [],
            },
        )

    policy = ExecutionPolicy(
        max_execution_seconds=4.0,
        http_policy=HttpExecutionPolicy(timeout_seconds=3.0, max_capture_bytes=200),
    )
    http_adapter = HttpBaselineAdapter(
        authorized_scope=["https://app.test"],
        policy=policy,
        probe_fn=_probe,
    )
    base_out = asyncio.run(
        http_adapter.execute(
            HttpRequestCapabilityInput(
                target_url="https://app.test/calc",
                method="POST",
                sample_count=1,
                timeout_seconds=30,
            )
        )
    )
    assert base_out.execution_status == CapabilityExecutionStatus.COMPLETED
    assert seen_timeout == [3.0]

    # SafeHttpVerifyAdapter: streaming cap, verifier artifact_refs, header block, cmd newline
    huge_payload_seen = False
    third_chunk_read = False

    def _safe_handler(request: httpx.Request) -> httpx.Response:
        nonlocal huge_payload_seen
        val = request.url.params.get("q", "")
        if val == "wsc_baseline_1":
            return httpx.Response(200, text="baseline")
        if val == "{{137*73}}":
            # 10001 appears within first 200 bytes; trailing garbage exceeds cap
            body = ("10001 " + ("A" * 1000)).encode("utf-8")

            class _Stream(httpx.AsyncByteStream):
                async def __aiter__(self):
                    nonlocal third_chunk_read
                    yield body[:100]
                    yield body[100:500]
                    third_chunk_read = True
                    yield body[500:]

                async def aclose(self) -> None:
                    return None

            huge_payload_seen = True
            return httpx.Response(200, stream=_Stream(), headers={"content-type": "text/plain"})
        return httpx.Response(200, text="other")

    safe_mat = InMemoryRequestMaterializer()
    safe_adapter = SafeHttpVerifyAdapter(
        authorized_scope=["https://app.test"],
        policy=policy,
        materializer=safe_mat,
        transport=httpx.MockTransport(_safe_handler),
    )
    safe_out = asyncio.run(
        safe_adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/render",
                method="GET",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
                payload_candidates=["{{137*73}}"],
                expected_marker="10001",
            )
        )
    )
    assert huge_payload_seen is True
    assert third_chunk_read is False
    assert safe_out.detection_status == DetectionStatus.CONFIRMED
    assert safe_out.artifact_refs
    assert all(safe_mat.get_artifact(r) is not None for r in safe_out.artifact_refs)

    # Newline smuggling in CMD_ECHO_CANARY must be rejected
    cmd_blocked = asyncio.run(
        safe_adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/ping",
                method="GET",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.CMD_ECHO_CANARY,
                payload_candidates=["host; echo $((137*73))\n"],
                expected_marker="10001",
            )
        )
    )
    assert cmd_blocked.error_code == "E_INVALID_ARGUMENT"

    # Expanded sensitive header block
    hdr_blocked = asyncio.run(
        safe_adapter.execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/render",
                method="GET",
                parameter_name="X-CSRF-Token",
                parameter_location=InputLocation.HEADER,
                verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
                payload_candidates=["{{137*73}}"],
                expected_marker="10001",
            )
        )
    )
    assert hdr_blocked.error_code == "E_UNSUPPORTED_INPUT"

    # Direct verifier rejects verified=True when artifact_refs is empty
    unbacked_safe = SafeHttpVerifyCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        requests_sent=2,
        proofs=[
            SafeHttpProof(
                verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
                matched_payload="{{137*73}}",
                evidence_excerpt="10001 Authorization: Bearer secret-tok",
                verified=True,
            )
        ],
        artifact_refs=[],
    )
    checked_safe = verify_safe_http_proofs(unbacked_safe)
    assert checked_safe.proofs[0].verified is False
    assert "secret-tok" not in checked_safe.proofs[0].evidence_excerpt
    assert checked_safe.detection_status != DetectionStatus.CONFIRMED

    # UnauthAccessAdapter: exposes materializer, records artifacts, merges cookies, verifier checks
    unauth_mat = InMemoryRequestMaterializer()
    unauth_mat.register_auth(
        "auth-1",
        ResolvedAuthContext(
            headers={"Cookie": "existing=1", "Authorization": "Bearer real-token"},
            cookies={"sid": "abc"},
        ),
    )
    seen_auth_cookies: list[str] = []

    def _unauth_handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("authorization") == "Bearer real-token":
            seen_auth_cookies.append(request.headers.get("cookie", ""))
        return httpx.Response(200, json={"users": [{"id": 1}, {"id": 2}]})

    unauth_adapter = UnauthAccessAdapter(
        authorized_scope=["https://app.test"],
        policy=policy,
        materializer=unauth_mat,
        transport=httpx.MockTransport(_unauth_handler),
    )
    assert unauth_adapter.materializer is unauth_mat
    unauth_out = asyncio.run(
        unauth_adapter.execute(
            UnauthAccessCapabilityInput(
                target_url="https://app.test/api/admin",
                method="GET",
                auth_ref="auth-1",
                check_modes=[UnauthAccessMode.NO_AUTH_HEADER],
            )
        )
    )
    assert "existing=1" in seen_auth_cookies[0]
    assert "sid=abc" in seen_auth_cookies[0]
    assert unauth_out.detection_status == DetectionStatus.CONFIRMED
    assert unauth_out.artifact_refs
    assert all(unauth_mat.get_artifact(r) is not None for r in unauth_out.artifact_refs)

    from websecuritycheck.validation.models import UnauthAccessCapabilityOutput

    unbacked_unauth = UnauthAccessCapabilityOutput(
        execution_status=CapabilityExecutionStatus.COMPLETED,
        detection_status=DetectionStatus.CONFIRMED,
        requests_sent=2,
        proofs=[
            UnauthAccessProof(
                check_mode=UnauthAccessMode.NO_AUTH_HEADER,
                http_status=200,
                similarity_score=1.0,
                evidence_excerpt="Bearer real-token",
                verified=True,
            )
        ],
        artifact_refs=[],
    )
    checked_unauth = verify_unauth_access_proofs(unbacked_unauth)
    assert checked_unauth.proofs[0].verified is False
    assert "real-token" not in checked_unauth.proofs[0].evidence_excerpt
    assert checked_unauth.detection_status != DetectionStatus.CONFIRMED


def test_dalfox_bool_poc_and_http_baseline_crlf_and_cookie_merge() -> None:
    mat = InMemoryRequestMaterializer()

    async def _fake_detect(url: str, param: str, **kwargs: Any) -> dict[str, Any]:
        return envelope(
            "ok",
            {
                "findings": [
                    {
                        "finding_type": "R",
                        "parameter_name": param,
                        "reflection_context": "HTML_TEXT",
                        "unencoded_chars": ["<", ">"],
                        "executable_poc": True,
                        "redacted_payload_summary": "<svg onload=alert(1)>",
                    }
                ],
                "reflection_detected": True,
                "reflection_contexts": ["HTML_TEXT"],
                "unencoded_chars": ["<", ">"],
                "csp_observed": False,
                "target_stable": True,
                "artifact_manifests": [
                    {
                        "artifact_ref": "art-dalfox-bool-1",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "media_type": "application/json",
                        "redaction_applied": True,
                    }
                ],
            },
        )

    dalfox = DalfoxDetectionAdapter(
        authorized_scope=["https://app.test"],
        materializer=mat,
        detect_fn=_fake_detect,
    )
    out = asyncio.run(
        dalfox.execute(
            XssDetectionCapabilityInput(
                target_url="https://app.test/search",
                method="GET",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                baseline_artifact_refs=["art-base-1"],
            )
        )
    )
    assert out.detection_status == DetectionStatus.CONFIRMED
    poc_ref = mat.latest_candidate_payload_ref("https://app.test/search", "q")
    assert poc_ref is not None
    assert mat.resolve_candidate_payload(poc_ref) == "<svg onload=alert(1)>"

    # executable_poc=False and whitespace-only strings must NOT confirm non-V findings
    for non_poc in (False, "   "):

        async def _non_poc_detect(
            url: str, param: str, _poc: Any = non_poc, **kwargs: Any
        ) -> dict[str, Any]:
            return envelope(
                "ok",
                {
                    "findings": [
                        {
                            "finding_type": "R",
                            "parameter_name": param,
                            "reflection_context": "HTML_TEXT",
                            "unencoded_chars": ["<", ">"],
                            "executable_poc": _poc,
                            "redacted_payload_summary": "<svg>",
                        }
                    ],
                    "reflection_detected": True,
                    "reflection_contexts": ["HTML_TEXT"],
                    "unencoded_chars": ["<", ">"],
                    "csp_observed": False,
                    "target_stable": True,
                    "artifact_manifests": [
                        {
                            "artifact_ref": "art-dalfox-nonpoc-1",
                            "artifact_type": "TOOL_RAW_OUTPUT",
                            "media_type": "application/json",
                            "redaction_applied": True,
                        }
                    ],
                },
            )

        dalfox_non_poc = DalfoxDetectionAdapter(
            authorized_scope=["https://app.test"],
            materializer=InMemoryRequestMaterializer(),
            detect_fn=_non_poc_detect,
        )
        non_poc_out = asyncio.run(
            dalfox_non_poc.execute(
                XssDetectionCapabilityInput(
                    target_url="https://app.test/search",
                    method="GET",
                    parameter_name="q",
                    parameter_location=InputLocation.QUERY,
                    baseline_artifact_refs=["art-base-1"],
                )
            )
        )
        assert non_poc_out.detection_status != DetectionStatus.CONFIRMED

    # HttpBaselineAdapter rejects CR/LF inside raw_request headers
    mat_crlf = InMemoryRequestMaterializer()
    mat_crlf.register_raw_request(
        "req-crlf-1",
        "GET / HTTP/1.1\r\nHost: app.test\r\nX-Bad: val\rinjected\r\n\r\n",
    )
    http_crlf = HttpBaselineAdapter(
        authorized_scope=["https://app.test"],
        materializer=mat_crlf,
    )
    crlf_out = asyncio.run(
        http_crlf.execute(
            HttpRequestCapabilityInput(
                target_url="https://app.test/",
                request_artifact_ref="req-crlf-1",
                sample_count=1,
            )
        )
    )
    assert crlf_out.execution_status == CapabilityExecutionStatus.FAILED
    assert crlf_out.error_code == "E_INVALID_ARGUMENT"

    # HttpBaselineAdapter merges materialized.cookies without dropping existing Cookie header
    seen_headers: list[dict[str, str]] = []

    async def _cap_probe(
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
    ) -> dict[str, Any]:
        seen_headers.append(dict(headers or {}))
        return envelope(
            "ok",
            {
                "status": 200,
                "response_headers": {},
                "response_body_size": 2,
                "response_body_text": "ok",
                "artifact_manifests": [],
            },
        )

    mat_cookie = InMemoryRequestMaterializer()
    mat_cookie.register_auth(
        "auth-c",
        ResolvedAuthContext(
            headers={"Cookie": "existing=1"},
            cookies={"added": "2"},
        ),
    )
    http_cookie = HttpBaselineAdapter(
        authorized_scope=["https://app.test"],
        materializer=mat_cookie,
        probe_fn=_cap_probe,
    )
    asyncio.run(
        http_cookie.execute(
            HttpRequestCapabilityInput(
                target_url="https://app.test/",
                auth_ref="auth-c",
                sample_count=1,
            )
        )
    )
    cookie_val = seen_headers[0].get("Cookie", "")
    assert "existing=1" in cookie_val
    assert "added=2" in cookie_val


def test_executor_charges_sqlmap_pass2_budget_and_handles_missing_location() -> None:
    from websecuritycheck.validation import SqlmapDetectionAdapter

    calls = 0

    async def _two_pass_detect(url: str, param: str, **kwargs: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return envelope(
            "ok",
            {
                "requested_techniques": kwargs["techniques"],
                "findings": [],
                "dbms_identified": None,
                "heuristic_signal_detected": calls == 1,
                "server_error_detected": calls == 1,
                "level_used": 1 if calls == 1 else 3,
                "target_stable": True,
                "auth_failure_detected": False,
                "rate_limited": False,
                "waf_or_filter_detected": False,
                "artifact_manifests": [
                    {
                        "artifact_ref": f"art-sqlmap-p{calls}",
                        "artifact_type": "TOOL_RAW_OUTPUT",
                        "media_type": "text/plain",
                        "redaction_applied": True,
                    }
                ],
            },
        )

    class _FakeHttp:
        async def execute(self, req: HttpRequestCapabilityInput) -> HttpRequestCapabilityOutput:
            return HttpRequestCapabilityOutput(
                execution_status=CapabilityExecutionStatus.COMPLETED,
                http_status=200,
                reachable=True,
                auth_failure_detected=False,
                rate_limited=False,
                waf_or_filter_detected=False,
                target_stable=True,
                baseline_ready=True,
                artifact_refs=["art-base-1"],
            )

    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        http_adapter=_FakeHttp(),  # type: ignore[arg-type]
        sqli_adapter=SqlmapDetectionAdapter(
            authorized_scope=["https://app.test"],
            detect_fn=_two_pass_detect,
        ),
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-SQLMAP-P2",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 200},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "baseline",
                    "capability_id": "HTTP_REQUEST",
                    "dependencies": [],
                    "stop_conditions": [],
                    "max_requests": 2,
                    "capability_arguments": {"sample_count": 2},
                },
                {
                    "test_case_id": "TC-002",
                    "tactic_step_ref": "sqli",
                    "capability_id": "SQLI_DETECTION",
                    "dependencies": ["TC-001"],
                    "stop_conditions": [],
                    "max_requests": 90,
                    "capability_arguments": {"max_requests": 90},
                },
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/items?id=1", "method": "GET"},
            "input": {"parameter": "id", "location": "QUERY"},
        },
    }
    res = asyncio.run(executor.execute_handoff(handoff))
    assert calls == 2
    assert res.estimated_requests_budget_used == 2 + 90 * 2


def test_http_baseline_streams_bounded_max_bytes_and_caps_manifest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    from mcp_servers.websec_tools import probes as l6_probes

    third_chunk_read = False
    seen_max_bytes: list[int] = []

    def _stream_handler(request: httpx.Request) -> httpx.Response:
        body = b"X" * 1000

        class _Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                nonlocal third_chunk_read
                yield body[:60]
                yield body[60:300]
                third_chunk_read = True
                yield body[300:]

            async def aclose(self) -> None:
                return None

        return httpx.Response(200, stream=_Stream(), headers={"content-type": "text/plain"})

    real_probe_http = l6_probes.probe_http

    async def _wrapped_probe(
        target: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        client: httpx.AsyncClient | None = None,
        max_bytes: int | None = None,
    ) -> dict[str, Any]:
        if max_bytes is not None:
            seen_max_bytes.append(max_bytes)
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(_stream_handler), follow_redirects=False
        ) as mock_client:
            return await real_probe_http(
                target,
                method=method,
                headers=headers,
                body=body,
                client=mock_client,
                max_bytes=max_bytes,
            )

    monkeypatch.setattr(l6_probes, "probe_http", _wrapped_probe)
    mat = InMemoryRequestMaterializer()
    adapter = HttpBaselineAdapter(
        authorized_scope=["https://app.test"],
        policy=ExecutionPolicy(http_policy=HttpExecutionPolicy(max_capture_bytes=120)),
        materializer=mat,
        probe_fn=_wrapped_probe,
    )
    out = asyncio.run(
        adapter.execute(HttpRequestCapabilityInput(target_url="https://app.test/", sample_count=1))
    )
    assert out.execution_status == CapabilityExecutionStatus.COMPLETED
    assert seen_max_bytes == [120]
    assert third_chunk_read is False
    assert len(out.artifact_refs) == 1
    manifest = mat.get_artifact(out.artifact_refs[0])
    assert manifest is not None and manifest.content is not None
    payload = json.loads(manifest.content)
    assert payload["response_body_size"] == 120
    assert payload["body_truncated"] is True
    assert len(payload["response_body_text"]) <= 120


def test_playwright_xss_dom_submit_click_timeout_raises_e_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Locator:
        @property
        def first(self) -> _Locator:
            return self

        async def count(self) -> int:
            return 1

        async def fill(self, value: str) -> None:
            return None

    class _DomTimeoutPage:
        def on(self, event: str, fn: Any) -> None:
            return None

        async def goto(self, url: str, **kwargs: Any) -> None:
            return None

        async def wait_for_load_state(self, state: str, **kwargs: Any) -> None:
            return None

        def locator(self, selector: str) -> _Locator:
            return _Locator()

        async def evaluate(self, expression: str, *args: Any) -> Any:
            if "form.querySelector" in expression:
                await asyncio.sleep(20)
            return {"executions": [], "cspBlocked": False, "cspViolations": []}

        async def content(self) -> str:
            return "<html></html>"

    class _Context:
        async def add_init_script(self, script: str) -> None:
            return None

        async def route(self, pattern: str, fn: Any) -> None:
            return None

        async def new_page(self) -> _DomTimeoutPage:
            return _DomTimeoutPage()

        async def close(self) -> None:
            return None

    class _Browser:
        async def new_context(self, **kwargs: Any) -> _Context:
            return _Context()

        async def close(self) -> None:
            return None

    class _Playwright:
        def __init__(self) -> None:
            self.chromium = SimpleNamespace(launch=self._launch)

        async def _launch(self, **kwargs: Any) -> _Browser:
            return _Browser()

        async def stop(self) -> None:
            return None

    async def _factory() -> _Playwright:
        return _Playwright()

    real_wait_for = l6_playwright_xss.asyncio.wait_for

    async def _fast_wait_for(coro: Any, timeout: float | None = None) -> Any:
        return await real_wait_for(coro, timeout=0.05)

    monkeypatch.setattr(l6_playwright_xss.asyncio, "wait_for", _fast_wait_for)
    with pytest.raises(ToolError) as exc:
        asyncio.run(
            l6_playwright_xss.verify_xss_browser(
                "http://127.0.0.1:3000/app",
                "q",
                parameter_location="DOM",
                canary_token="wsc_domto_1234",
                timeout_seconds=5.0,
                playwright_factory=_factory,
            )
        )
    assert exc.value.code == "E_TIMEOUT"


def test_all_http_adapters_block_under_browser_only_allowed_capabilities() -> None:
    from websecuritycheck.validation import (
        CveSafeCheckCapabilityInput,
        NucleiCveAdapter,
        SqliDetectionCapabilityInput,
        SqlmapDetectionAdapter,
    )

    policy = ExecutionPolicy(
        allowed_capabilities=[CapabilityType.BROWSER_INTERACTION],
        browser_policy=BrowserExecutionPolicy(enabled=True),
    )
    scope = ["https://app.test"]

    http_out = asyncio.run(
        HttpBaselineAdapter(authorized_scope=scope, policy=policy).execute(
            HttpRequestCapabilityInput(target_url="https://app.test/", sample_count=1)
        )
    )
    assert http_out.error_code == "E_POLICY_BLOCKED"

    dalfox_out = asyncio.run(
        DalfoxDetectionAdapter(authorized_scope=scope, policy=policy).execute(
            XssDetectionCapabilityInput(
                target_url="https://app.test/search",
                method="GET",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                baseline_artifact_refs=["art-base-1"],
            )
        )
    )
    assert dalfox_out.error_code == "E_POLICY_BLOCKED"

    nuclei_out = asyncio.run(
        NucleiCveAdapter(authorized_scope=scope, policy=policy).execute(
            CveSafeCheckCapabilityInput(
                target_url="https://app.test/",
                template_allowlist_refs=["tpl-safe-http-reachability-check"],
            )
        )
    )
    assert nuclei_out.error_code == "E_POLICY_BLOCKED"

    safe_out = asyncio.run(
        SafeHttpVerifyAdapter(authorized_scope=scope, policy=policy).execute(
            SafeHttpVerifyCapabilityInput(
                target_url="https://app.test/render",
                method="GET",
                parameter_name="q",
                parameter_location=InputLocation.QUERY,
                verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
                payload_candidates=["{{137*73}}"],
                expected_marker="10001",
            )
        )
    )
    assert safe_out.error_code == "E_POLICY_BLOCKED"

    unauth_out = asyncio.run(
        UnauthAccessAdapter(authorized_scope=scope, policy=policy).execute(
            UnauthAccessCapabilityInput(target_url="https://app.test/admin", method="GET")
        )
    )
    assert unauth_out.error_code == "E_POLICY_BLOCKED"

    sqli_out = asyncio.run(
        SqlmapDetectionAdapter(authorized_scope=scope, policy=policy).execute(
            SqliDetectionCapabilityInput(
                target_url="https://app.test/items?id=1",
                method="GET",
                parameter_name="id",
                parameter_location=InputLocation.QUERY,
                baseline_artifact_refs=["art-base-1"],
            )
        )
    )
    assert sqli_out.error_code == "E_POLICY_BLOCKED"


def test_browser_recon_uses_context_route_and_isolation_kwargs() -> None:
    context_kwargs_seen: dict[str, Any] = {}
    context_route_attached = False
    page_route_attached = False

    class _Page:
        url = "http://127.0.0.1:3000/"

        async def route(self, pattern: str, fn: Any) -> None:
            nonlocal page_route_attached
            page_route_attached = True

        def on(self, event: str, fn: Any) -> None:
            return None

        async def goto(self, url: str, **kwargs: Any) -> None:
            self.url = url

        async def evaluate(self, script: str) -> dict[str, Any]:
            return {
                "page_url": self.url,
                "forms": [],
                "dom_inputs": [],
                "links": [],
                "interactive": [],
                "has_captcha": False,
                "has_password_input": False,
            }

    class _Context:
        async def route(self, pattern: str, fn: Any) -> None:
            nonlocal context_route_attached
            context_route_attached = True

        async def new_page(self) -> _Page:
            return _Page()

        async def close(self) -> None:
            return None

    class _Browser:
        async def new_context(self, **kwargs: Any) -> _Context:
            context_kwargs_seen.update(kwargs)
            return _Context()

        async def close(self) -> None:
            return None

    class _Playwright:
        def __init__(self) -> None:
            self.chromium = SimpleNamespace(launch=self._launch)

        async def _launch(self, **kwargs: Any) -> _Browser:
            return _Browser()

        async def stop(self) -> None:
            return None

    async def _factory() -> _Playwright:
        return _Playwright()

    asyncio.run(
        l6_browser.explore_browser("http://127.0.0.1:3000/", playwright_factory=_factory)
    )
    assert context_kwargs_seen["service_workers"] == "block"
    assert context_kwargs_seen["accept_downloads"] is False
    assert context_route_attached is True
    assert page_route_attached is False


def test_executor_clamps_negative_case_max_req_and_guards_missing_location() -> None:
    from websecuritycheck.validation.executor import _PlanRunContext

    seen_sample_counts: list[int] = []

    class _FakeHttp:
        async def execute(self, req: HttpRequestCapabilityInput) -> HttpRequestCapabilityOutput:
            seen_sample_counts.append(req.sample_count)
            return HttpRequestCapabilityOutput(
                execution_status=CapabilityExecutionStatus.COMPLETED,
                http_status=200,
                reachable=True,
                auth_failure_detected=False,
                rate_limited=False,
                waf_or_filter_detected=False,
                target_stable=True,
                baseline_ready=True,
                artifact_refs=["art-base-1"],
            )

    executor = ValidationPlanExecutor(
        authorized_scope=["https://app.test"],
        http_adapter=_FakeHttp(),  # type: ignore[arg-type]
    )
    handoff = {
        "plan": {
            "plan_id": "PLAN-NEG-MAX",
            "hypothesis_ref": "HYP-001",
            "execution_limits": {"aggregate_max_requests": 1},
            "test_cases": [
                {
                    "test_case_id": "TC-001",
                    "tactic_step_ref": "baseline",
                    "capability_id": "HTTP_REQUEST",
                    "dependencies": [],
                    "stop_conditions": [],
                    "max_requests": -5,
                    "capability_arguments": {"sample_count": 3},
                }
            ],
        },
        "resolved_target": {
            "endpoint": {"url": "https://app.test/", "method": "GET"},
            "input": {"parameter": "q", "location": "QUERY"},
        },
    }
    res = asyncio.run(executor.execute_handoff(handoff))
    assert seen_sample_counts == [1]
    assert res.estimated_requests_budget_used == 1

    # Direct guard test: missing param_location never raises AssertionError
    for cap_id, handler in (
        ("SQLI_DETECTION", executor._execute_sqli_detection),
        ("XSS_DETECTION", executor._execute_xss_detection),
        ("BROWSER_INTERACTION", executor._execute_browser_interaction),
    ):
        ctx = _PlanRunContext(
            plan_id="PLAN-NOLOC",
            hypothesis_ref="HYP-001",
            target_url="https://app.test/",
            method="GET",
            param_name="q",
            param_location=None,
            request_template_ref=None,
            auth_ref=None,
            resolved_cve={},
            plan_caps={cap_id},
            aggregate_budget=20,
            baseline_refs=["art-base-1"],
        )
        stopped = asyncio.run(
            handler(
                ctx,
                {
                    "test_case_id": "TC-X",
                    "tactic_step_ref": "step",
                    "capability_id": cap_id,
                    "max_requests": 10,
                },
            )
        )
        assert stopped is True
        assert ctx.stop_reason == "MISSING_RESOLVED_TARGET"
        assert ctx.case_results[-1].status == "SKIPPED"
        assert ctx.case_results[-1].skip_reason == "MISSING_RESOLVED_TARGET"
