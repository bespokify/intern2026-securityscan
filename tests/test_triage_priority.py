"""Unit tests for Canary input priority ordering and minified JS FormGroup body inference."""

from __future__ import annotations

from mcp_servers.websec_tools.recon.js_bundle import extract_endpoints_from_js
from websecuritycheck.domain.analysis_models import EvidenceId, InputCandidate, InputId
from websecuritycheck.domain.enums import DiscoverySource, InputLocation
from websecuritycheck.domain.models import EndpointDefinition, Id
from websecuritycheck.triage.runner import _canary_input_priority_key


def test_canary_priority_orders_api_body_and_query_ahead_of_headers_and_static() -> None:
    ep_static = EndpointDefinition(
        endpoint_id=Id("000000000001"),
        origin="http://lab.local",
        path="/assets/config",
        method="GET",
        discovery_sources=[DiscoverySource.BROWSER],
    )
    ep_login = EndpointDefinition(
        endpoint_id=Id("000000000099"),
        origin="http://lab.local",
        path="/rest/user/login",
        method="POST",
        discovery_sources=[DiscoverySource.BROWSER],
    )
    ep_search = EndpointDefinition(
        endpoint_id=Id("000000000050"),
        origin="http://lab.local",
        path="/rest/products/search",
        method="GET",
        discovery_sources=[DiscoverySource.BROWSER],
    )
    inp_hdr = InputCandidate(
        input_id=InputId("INP-001"),
        endpoint_id=Id("000000000001"),
        location=InputLocation.HEADER,
        parameter_name="X-Test",
        evidence_refs=[EvidenceId("EVD-001")],
    )
    inp_login = InputCandidate(
        input_id=InputId("INP-099"),
        endpoint_id=Id("000000000099"),
        location=InputLocation.JSON_BODY,
        parameter_name="email",
        evidence_refs=[EvidenceId("EVD-002")],
    )
    inp_search = InputCandidate(
        input_id=InputId("INP-050"),
        endpoint_id=Id("000000000050"),
        location=InputLocation.QUERY,
        parameter_name="q",
        evidence_refs=[EvidenceId("EVD-003")],
    )
    ep_map = {"000000000001": ep_static, "000000000099": ep_login, "000000000050": ep_search}
    ordered_a = sorted(
        [inp_hdr, inp_login, inp_search],
        key=lambda c: _canary_input_priority_key(ep_map.get(c.endpoint_id), c),
    )
    ordered_b = sorted(
        [inp_search, inp_hdr, inp_login],
        key=lambda c: _canary_input_priority_key(ep_map.get(c.endpoint_id), c),
    )
    assert [c.input_id for c in ordered_a] == ["INP-050", "INP-099", "INP-001"]
    assert [c.input_id for c in ordered_b] == [c.input_id for c in ordered_a]


def test_js_bundle_minified_angular_http_post_infers_nearby_formgroup_keys() -> None:
    bundle = (
        't.loginForm=new r.FormGroup({email:new r.FormControl(""),'
        'password:new r.FormControl("")});'
        'function submit(n){return e.http.post(this.host+"/rest/user/login",n)}'
    )
    endpoints = extract_endpoints_from_js(bundle, base_origin="http://192.168.137.1:3000")
    login_eps = [
        ep for ep in endpoints if ep["method"] == "POST" and ep["path"] == "/rest/user/login"
    ]
    assert len(login_eps) == 1
    assert set(login_eps[0]["body_params"]) >= {"email", "password"}

    # Keyword literal second argument (null/undefined) must NOT borrow adjacent FormGroup keys.
    null_bundle = (
        't.form=new r.FormGroup({email:new r.FormControl("")});'
        'function ping(){return e.http.post(this.host+"/rest/ping",null)}'
    )
    null_eps = extract_endpoints_from_js(null_bundle, base_origin="http://192.168.137.1:3000")
    ping_eps = [ep for ep in null_eps if ep["method"] == "POST" and ep["path"] == "/rest/ping"]
    assert len(ping_eps) == 1
    assert ping_eps[0]["body_params"] == []


def test_js_bundle_infers_body_keys_across_service_wrapper_call_sites() -> None:
    filler = "/* padding */" * 200  # > 2500 chars away from http.post
    bundle = (
        "class LoginCmp{submit(){this.user={email:this.e.value,password:this.p.value};"
        "this.userService.login(this.user)}}"
        + filler
        + 'class UserSvc{login(e){return this.http.post(this.host+"/rest/user/login",e)}'
        'map(e){return this.http.post(this.host+"/rest/noop",e)}}'
        "arr.map({unrelated:1});"
    )
    endpoints = extract_endpoints_from_js(bundle, base_origin="http://192.168.137.1:3000")
    by_path = {ep["path"]: ep["body_params"] for ep in endpoints if ep["method"] == "POST"}
    assert set(by_path["/rest/user/login"]) >= {"email", "password"}
    assert by_path["/rest/noop"] == []

    # 2-arg enclosing method must NOT bleed into preceding login(e),
    # `function(e)` must NOT match as method name,
    # and `state={secret:1}` must NOT match minified ref `e`.
    bleed_bundle = (
        'class Svc{login(e){return this.http.post(this.host+"/rest/user/login",e)}'
        'logout(e,t){return this.http.post(this.host+"/rest/user/logout",e)}}'
        'function(e){return this.http.post(this.host+"/api/fn",e)}'
        'class SubmitSvc{submit(e){return this.http.post(this.host+"/api/submit",e)}}'
        "svc.login({email:1});"
        "x.function({bad:1});"
        "const state={secret:1};svc.submit(e);"
    )
    bleed_eps = {
        ep["path"]: ep["body_params"]
        for ep in extract_endpoints_from_js(bleed_bundle, base_origin="http://192.168.137.1:3000")
        if ep["method"] == "POST"
    }
    assert bleed_eps["/rest/user/logout"] == []
    assert bleed_eps["/api/fn"] == []
    assert bleed_eps["/api/submit"] == []

