"""Hardening regression tests for policy.scope_guard, judge, steering, and auth_bootstrap."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from _builders import draft
from websecuritycheck.policy.judge import JudgeIssue, _about_a_finding
from websecuritycheck.policy.scope_guard import in_scope, normalize_scope
from websecuritycheck.policy.steering import check_grounding
from websecuritycheck.recon.auth_bootstrap import (
    AuthBootstrapConfig,
    AuthBootstrapError,
    AuthSessionManager,
    _validate_header_pair,
)
from websecuritycheck.results.models import CheckOutput


class TestScopeGuardHardening:
    def test_cidr_scope_matches_http_ip_targets(self) -> None:
        assert in_scope("http://10.0.0.1/", ["10.0.0.0/8"]).allowed is True
        assert in_scope("https://10.255.0.5:8443/api", ["10.0.0.0/8"]).allowed is True
        assert in_scope("http://192.168.1.1/", ["10.0.0.0/8"]).allowed is False
        assert in_scope("http://[2001:db8::1]/", ["2001:db8::/32"]).allowed is True
        assert in_scope("http://[2001:db9::1]/", ["2001:db8::/32"]).allowed is False

    def test_ipv6_canonicalization_and_ipv4_mapped_unwrapping(self) -> None:
        assert in_scope("http://[0:0:0:0:0:0:0:1]/", ["http://[::1]/"]).allowed is True
        assert in_scope("http://[::ffff:127.0.0.1]/", ["http://127.0.0.1/"]).allowed is True
        assert in_scope("http://127.0.0.1/", ["http://[::ffff:127.0.0.1]/"]).allowed is True
        assert in_scope("http://[::ffff:10.0.0.1]/", ["10.0.0.0/8"]).allowed is True
        assert in_scope("http://[::ffff:10.0.0.1]/", ["http://10.0.0.1/"]).allowed is True

    def test_ipv6_zone_id_rejected(self) -> None:
        assert in_scope("http://[::1%25eth0]/", ["http://[::1]/"]).allowed is False
        assert in_scope("http://[fe80::1%eth0]/", ["http://[fe80::1]/"]).allowed is False
        with pytest.raises(ValueError):
            normalize_scope(["http://[::1%25eth0]/"])

    def test_path_traversal_and_encoded_separators_rejected(self) -> None:
        scope = ["https://example.com/api"]
        assert in_scope("https://example.com/api/../admin", scope).allowed is False
        assert in_scope("https://example.com/api/%2e%2e/admin", scope).allowed is False
        assert in_scope("https://example.com/api/%2E%2E/admin", scope).allowed is False
        assert in_scope("https://example.com/api/%2f../admin", scope).allowed is False
        assert in_scope("https://example.com/api/..\\admin", scope).allowed is False
        assert in_scope("https://example.com/api/..;/admin", scope).allowed is False
        assert in_scope("https://example.com/api/%252e%252e/admin", scope).allowed is False
        assert in_scope("https://example.com/api/%252fadmin", scope).allowed is False
        assert in_scope("https://example.com/api/%255cadmin", scope).allowed is False
        assert in_scope("https://example.com/api/v1/users", scope).allowed is True

    def test_path_traversal_rejected_for_host_wide_and_cidr_scope(self) -> None:
        assert (
            in_scope("https://example.com/api/%2e%2e/admin", ["https://example.com/"]).allowed
            is False
        )
        assert (
            in_scope("https://example.com/api/../admin", ["https://example.com/"]).allowed is False
        )
        assert in_scope("http://10.0.0.1/api/%2e%2e/admin", ["10.0.0.0/8"]).allowed is False

    def test_embedded_credentials_rejected(self) -> None:
        assert in_scope("https://user:pass@example.com/", ["https://example.com/"]).allowed is False
        assert in_scope("https://user@example.com/", ["https://example.com/"]).allowed is False
        assert in_scope("https://@example.com/", ["https://example.com/"]).allowed is False
        assert in_scope("https://:pass@example.com/", ["https://example.com/"]).allowed is False
        with pytest.raises(ValueError):
            normalize_scope(["https://user:pass@example.com/"])

    def test_control_chars_whitespace_and_authority_backslash_rejected(self) -> None:
        scope = ["https://example.com/"]
        assert in_scope("https://example.com/\r\nX-Test:1", scope).allowed is False
        assert in_scope("https://example.com/\x00admin", scope).allowed is False
        assert in_scope("https://example.com/\x7fadmin", scope).allowed is False
        assert in_scope("https://example.com/a b", scope).allowed is False
        assert in_scope("https://example.com\\@evil.com/", scope).allowed is False
        with pytest.raises(ValueError):
            normalize_scope(["https://example.com/\r\nX:1"])

    def test_allow_subdomains_disabled_for_ip_literals(self) -> None:
        decision = in_scope("https://evil.127.0.0.1/", ["https://127.0.0.1"], allow_subdomains=True)
        assert decision.allowed is False
        assert (
            in_scope("http://sub.10.0.0.1/", ["http://10.0.0.1"], allow_subdomains=True).allowed
            is False
        )


class TestJudgeAndSteeringHardening:
    def test_judge_drops_empty_subject_issues(self) -> None:
        output = CheckOutput(findings=[draft(title="Missing CSP header")], notes="")
        issues = [
            JudgeIssue(rule="follows", subject="", detail="blank subject"),
            JudgeIssue(rule="method", subject="   ", detail="whitespace subject"),
            JudgeIssue(rule="follows", subject="Missing CSP header", detail="valid objection"),
        ]
        kept = _about_a_finding(issues, output)
        assert [issue.detail for issue in kept] == ["valid objection"]

    def test_steering_grounding_handles_empty_or_short_location(self) -> None:
        corpus = '{"hostname": "example.com", "port": 443}'
        assert check_grounding([draft(location="   ")], corpus) != []
        assert check_grounding([draft(location="ab")], corpus) != []
        assert check_grounding([draft(location="/")], corpus) == []


class TestAuthSessionManagerHardening:
    def test_refuses_excluded_scope_target_on_init(self) -> None:
        cfg = AuthBootstrapConfig(mode="json_api", login_url="/login")
        with pytest.raises(AuthBootstrapError, match=r"excluded_scope|outside"):
            AuthSessionManager(
                cfg,
                target_url="http://10.0.0.1:8000",
                authorized_scope=["10.0.0.0/8"],
                excluded_scope=["http://10.0.0.1:8000"],
            )

    def test_refuses_login_url_in_excluded_scope(self) -> None:
        cfg = AuthBootstrapConfig(mode="json_api", login_url="http://10.0.0.1:8000/login")
        mgr = AuthSessionManager(
            cfg,
            target_url="http://10.0.0.2:8000",
            authorized_scope=["10.0.0.0/8"],
            excluded_scope=["http://10.0.0.1:8000"],
        )
        with pytest.raises(AuthBootstrapError, match=r"excluded_scope|outside"):
            asyncio.run(mgr.bootstrap())

    def test_rejects_crlf_in_header_name_and_extracted_token(self) -> None:
        def ok_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"token": "good\r\nX-Injected: 1"})

        cfg_bad_token = AuthBootstrapConfig(mode="json_api", login_url="/login")
        mgr_bad_token = AuthSessionManager(
            cfg_bad_token,
            target_url="http://127.0.0.1:8000",
            authorized_scope=["http://127.0.0.1:8000"],
            transport=httpx.MockTransport(ok_handler),
        )
        with pytest.raises(AuthBootstrapError):
            asyncio.run(mgr_bad_token.bootstrap())

        def clean_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"token": "clean_tok"})

        cfg_bad_header = AuthBootstrapConfig(
            mode="json_api",
            login_url="/login",
            header_name="X-Auth\r\nEvil",
        )
        mgr_bad_header = AuthSessionManager(
            cfg_bad_header,
            target_url="http://127.0.0.1:8000",
            authorized_scope=["http://127.0.0.1:8000"],
            transport=httpx.MockTransport(clean_handler),
        )
        with pytest.raises(AuthBootstrapError):
            asyncio.run(mgr_bad_header.bootstrap())

    def test_redacts_transport_exceptions_and_guards_bad_port(self) -> None:
        def failing_handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("failed with Bearer supersecret999")

        cfg = AuthBootstrapConfig(mode="json_api", login_url="/login")
        mgr = AuthSessionManager(
            cfg,
            target_url="http://127.0.0.1:8000",
            authorized_scope=["http://127.0.0.1:8000"],
            transport=httpx.MockTransport(failing_handler),
        )
        with pytest.raises(AuthBootstrapError) as exc_info:
            asyncio.run(mgr.bootstrap())
        assert "supersecret999" not in str(exc_info.value)

        with pytest.raises(AuthBootstrapError):
            AuthSessionManager(
                AuthBootstrapConfig(mode="storage_state", storage_state_path="nonexistent.json"),
                target_url="http://127.0.0.1:badport",
                authorized_scope=["http://127.0.0.1:8000"],
            )

    def test_storage_state_and_html_form_reject_crlf_and_nul(self, tmp_path: Path) -> None:
        cookie_state = tmp_path / "bad_cookie.json"
        cookie_state.write_text(
            json.dumps(
                {
                    "cookies": [
                        {
                            "name": "sid",
                            "value": "bad\r\nX-Evil: 1",
                            "domain": "127.0.0.1",
                            "path": "/",
                        }
                    ],
                    "origins": [],
                }
            ),
            encoding="utf-8",
        )
        mgr_cookie = AuthSessionManager(
            AuthBootstrapConfig(mode="storage_state", storage_state_path=str(cookie_state)),
            target_url="http://127.0.0.1:8000",
            authorized_scope=["http://127.0.0.1:8000"],
        )
        with pytest.raises(AuthBootstrapError):
            asyncio.run(mgr_cookie.bootstrap())

        ls_state = tmp_path / "bad_ls.json"
        ls_state.write_text(
            json.dumps(
                {
                    "cookies": [],
                    "origins": [
                        {
                            "origin": "http://127.0.0.1:8000",
                            "localStorage": [{"name": "token", "value": "tok\r\nX-Evil: 1"}],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        mgr_ls = AuthSessionManager(
            AuthBootstrapConfig(
                mode="storage_state",
                storage_state_path=str(ls_state),
                local_storage_token_key="token",
            ),
            target_url="http://127.0.0.1:8000",
            authorized_scope=["http://127.0.0.1:8000"],
        )
        with pytest.raises(AuthBootstrapError):
            asyncio.run(mgr_ls.bootstrap())

        with pytest.raises(AuthBootstrapError):
            _validate_header_pair("Cookie", "sid=abc\x00def")
