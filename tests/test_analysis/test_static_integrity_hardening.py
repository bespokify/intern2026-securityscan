"""Security hardening regression tests for Task 3 static integrity controls."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path

import httpx
import pytest

from test_analysis.fixtures import (
    make_opengrep_envelope,
    make_route_binding_artifact,
    make_shop_analysis_request_with_scope,
    make_taint_opengrep_finding,
    make_test_trust_policy,
)
from websecuritycheck.analysis.ast_taint.models import (
    AST_TAINT_PRODUCER_ID,
    METHOD_AST_TAINT_V1,
    METHOD_DIGEST_AST_TAINT_V1,
    REVIEWED_AST_TAINT_PRODUCER,
    _regex_guard_is_strict,
)
from websecuritycheck.analysis.ast_taint.python_tracer import _py_check_guard_vars
from websecuritycheck.analysis.ast_taint.template_safety import (
    SAFE_ESCAPED_TEMPLATE_REASON,
    check_template_render_safety,
)
from websecuritycheck.analysis.correlation import (
    CorrelationTrustPolicy,
    FlowTrust,
    classify_injection_sink,
    verify_route_binding_artifact,
)
from websecuritycheck.analysis.cve import CachedOSVCVEProvider, LiveOSVCVEProvider
from websecuritycheck.analysis.cve.models import CVEProviderError
from websecuritycheck.analysis.misconfig.static_audit import scan_repository_misconfigurations
from websecuritycheck.analysis.secrets.scanner import _mask_secret, scan_repository_secrets
from websecuritycheck.analysis.sinks import extract_sink_candidates
from websecuritycheck.analysis.sinks.integrity import (
    _repackage_sink_evidence,
    verify_sink_evidence_integrity,
)
from websecuritycheck.analysis.sinks.trace_parser import _parse_trace_node, sanitize_sink_text
from websecuritycheck.domain.enums import ArtifactType, TechnologyCategory, TestingMode


def _count_exposed_chars(raw: str, masked: str) -> int:
    """Return total characters outside the ``****`` mask placeholder."""
    if masked == "****":
        return 0
    prefix, sep, suffix = masked.partition("****")
    assert sep == "****", f"Expected **** placeholder in {masked!r}"
    assert raw.startswith(prefix) and raw.endswith(suffix)
    return len(prefix) + len(suffix)


def test_mask_secret_exposes_at_most_four_chars() -> None:
    masked_13 = _mask_secret("13charspasswd", "generic_high_entropy_secret")
    assert masked_13 == "****"
    assert _count_exposed_chars("13charspasswd", masked_13) <= 4

    masked_19 = _mask_secret("1234567890123456789", "generic_high_entropy_secret")
    assert masked_19 == "****"

    long_secret = "sk_live_9876543210abcdefABCDEF98765432"
    masked_long = _mask_secret(long_secret, "stripe_live_key")
    assert _count_exposed_chars(long_secret, masked_long) <= 4
    assert "sk_live_" not in masked_long


def test_secrets_scanner_redacts_single_line_space_separated_pem(tmp_path: Path) -> None:
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
    (tmp_path / "key.cfg").write_text(
        f'KEY = "-----BEGIN RSA PRIVATE KEY----- {pem_body} -----END RSA PRIVATE KEY-----"\n',
        encoding="utf-8",
    )
    res = scan_repository_secrets(tmp_path)
    assert res.findings
    serialized = res.model_dump_json()
    assert pem_body not in serialized
    assert any(
        "[REDACTED_PEM_BODY]" in line
        for f in res.findings
        for line in f.redacted_context_lines
    )


def test_trace_parser_redacts_truncated_pem_basic_auth_and_tokens() -> None:
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj"
    cleaned, redacted = sanitize_sink_text(
        f"-----BEGIN RSA PRIVATE KEY-----\n{pem_body}",
        "src/app.py",
    )
    assert cleaned is None
    assert redacted is True

    basic_clean, basic_redacted = sanitize_sink_text(
        "Authorization: Basic dXNlcjpwYXNz",
        "src/app.py",
    )
    assert basic_redacted is True
    assert basic_clean is not None
    assert "dXNlcjpwYXNz" not in basic_clean
    assert "Basic <redacted>" in basic_clean
    assert "Bearer <redacted>" not in basic_clean

    bearer_clean, bearer_redacted = sanitize_sink_text(
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9token",
        "src/app.py",
    )
    assert bearer_redacted is True
    assert bearer_clean is not None
    assert "Bearer <redacted>" in bearer_clean

    for secret_sample, raw_token in (
        (
            "url = https://api.example.com?api_key=sk_live_AbCdEf1234567890",
            "sk_live_AbCdEf1234567890",
        ),
        ("k = rk_live_ZzYyXx1234567890", "rk_live_ZzYyXx1234567890"),
        (
            "t = github_pat_11AAAAAA0000111122223333_abcdef",
            "github_pat_11AAAAAA0000111122223333_abcdef",
        ),
        ("g = AIzaSyD1234567890abcdef1234567890", "AIzaSyD1234567890abcdef1234567890"),
    ):
        tok_clean, tok_redacted = sanitize_sink_text(secret_sample, "src/app.py")
        assert tok_redacted is True
        assert tok_clean is None or raw_token not in tok_clean


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "/etc/passwd",
        ".//etc/passwd",
        "../../etc/passwd",
        "./../secret.py",
        "C:/Windows/win.ini",
        "node_modules/pkg/index.js",
    ],
)
def test_trace_parser_rejects_unsafe_trace_node_paths(unsafe_path: str) -> None:
    node = {
        "location": {"path": unsafe_path, "start": {"line": 10, "col": 1}},
        "content": "req.query.q",
    }
    assert _parse_trace_node(node, "src/app.py") is None


def test_misconfig_multiline_js_template_literal_jwt_secret_redacted(tmp_path: Path) -> None:
    line1_secret = "super-secret-multiline-part-one"
    line2_secret = "super-secret-multiline-part-two"
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.js").write_text(
        "const jwt = require('jsonwebtoken');\n"
        f"const tok = jwt.sign(payload, `{line1_secret}\n"
        f"{line2_secret}`);\n",
        encoding="utf-8",
    )
    records = scan_repository_misconfigurations(tmp_path)
    jwt_recs = [r for r in records if r.category == "JWT_WEAK_CONFIG"]
    assert len(jwt_recs) == 1
    assert line1_secret not in jwt_recs[0].evidence_excerpt
    assert line2_secret not in jwt_recs[0].evidence_excerpt
    assert "[REDACTED_JWT_SECRET]" in jwt_recs[0].evidence_excerpt


def test_classify_injection_sink_opengrep_ast_refined_requires_trusted_producer() -> None:
    req = make_shop_analysis_request_with_scope(
        source_repo_path="C:/repo",
        source_repository_ref="C:/repo",
        testing_mode=TestingMode.WHITEBOX,
    )
    rule_id = "python.sqlalchemy.security.audit.sqli.raw-sql"
    ruleset_sha = "c" * 64
    finding = make_taint_opengrep_finding(
        rule_id=rule_id,
        file="app/views.py",
        start_line=12,
        source_file="app/views.py",
        source_line=8,
        source_snippet="request.json",
    )
    env = make_opengrep_envelope([finding], path="C:/repo")
    sink_res = extract_sink_candidates(req, env)
    sink = sink_res.sink_candidates[0]
    man = sink_res.artifact_manifests[0]
    meta = sink_res.sink_metadata[sink.sink_id]
    evd = sink_res.analysis_evidence_records[0].model_copy(
        update={
            "execution_ref": "EXEC-100",
            "provenance": {
                **sink_res.analysis_evidence_records[0].provenance,
                "ruleset_sha256": ruleset_sha,
                "source_repository_ref": "C:/repo",
                "source_revision": "rev-100",
                "taint_origin": "opengrep_ast_refined",
                "ast_taint_provenance": {
                    "producer_id": AST_TAINT_PRODUCER_ID,
                    "method": METHOD_AST_TAINT_V1,
                    "method_digest": METHOD_DIGEST_AST_TAINT_V1,
                },
            },
        }
    )

    untrusted_policy = make_test_trust_policy(rule_ids=[rule_id], ruleset_sha256=ruleset_sha)
    assert untrusted_policy.trusted_taint_producers == ()
    scope_untrusted = classify_injection_sink(
        sink, man, evd, meta, request=req, trust_policy=untrusted_policy
    )
    assert scope_untrusted.flow_trust != FlowTrust.TRUSTED_TAINT
    assert scope_untrusted.flow_trust == FlowTrust.UNTRUSTED_TAINT

    trusted_policy = CorrelationTrustPolicy(
        approved_rulesets=untrusted_policy.approved_rulesets,
        trusted_route_producers=untrusted_policy.trusted_route_producers,
        trusted_taint_producers=(REVIEWED_AST_TAINT_PRODUCER,),
    )
    scope_trusted = classify_injection_sink(
        sink, man, evd, meta, request=req, trust_policy=trusted_policy
    )
    assert scope_trusted.flow_trust == FlowTrust.TRUSTED_TAINT


def test_verify_route_binding_artifact_rejects_malformed_and_mismatched_manifests() -> None:
    req = make_shop_analysis_request_with_scope(
        source_repo_path="C:/repo",
        source_repository_ref="C:/repo",
        testing_mode=TestingMode.WHITEBOX,
    )
    ep = req.target_model.endpoints[0]
    trust_policy = make_test_trust_policy()

    def _run_case(evd, man, art_ref):
        req_b = req.model_copy(update={"evidence_records": [*req.evidence_records, evd]})
        return verify_route_binding_artifact(
            art_ref.model_copy(update={"manifest": man}),
            req_b,
            trust_policy=trust_policy,
        )

    # 1. manifest.content is None
    evd, man, art_ref = make_route_binding_artifact(
        endpoint_id=ep.endpoint_id, method=ep.method, path=ep.path
    )
    assert _run_case(evd, man.model_copy(update={"content": None}), art_ref)[0] is None

    # 2. valid JSON non-dict ("[]" and "null") with matching hash and size
    for raw_non_dict in ("[]", "null"):
        raw_bytes = raw_non_dict.encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        evd_nd = evd.model_copy(update={"sha256_hash": digest, "size_bytes": len(raw_bytes)})
        man_nd = man.model_copy(
            update={"content": raw_non_dict, "sha256_hash": digest, "size_bytes": len(raw_bytes)}
        )
        assert _run_case(evd_nd, man_nd, art_ref)[0] is None

    # 3. mismatched artifact_ref
    assert _run_case(evd, man.model_copy(update={"artifact_ref": "other-ref"}), art_ref)[0] is None

    # 4. mismatched artifact_type
    bad_type_man = man.model_copy(update={"artifact_type": ArtifactType.HTTP_RAW_EXCHANGE})
    assert _run_case(evd, bad_type_man, art_ref)[0] is None

    # 5. size_bytes mismatch (record and manifest)
    bad_evd_size = evd.model_copy(update={"size_bytes": man.size_bytes + 5})
    bad_man_size = man.model_copy(update={"size_bytes": man.size_bytes + 5})
    assert _run_case(bad_evd_size, man, art_ref)[0] is None
    assert _run_case(evd, bad_man_size, art_ref)[0] is None


def test_repackage_sink_evidence_fails_closed_on_corrupted_json_and_hash_mismatch() -> None:
    req = make_shop_analysis_request_with_scope(
        source_repo_path="C:/repo",
        source_repository_ref="C:/repo",
        testing_mode=TestingMode.WHITEBOX,
    )
    finding = make_taint_opengrep_finding(
        rule_id="python.sqlalchemy.security.audit.sqli.raw-sql",
        file="app/views.py",
        start_line=12,
        source_file="app/views.py",
        source_line=8,
        source_snippet="request.args.get('q')",
    )
    env = make_opengrep_envelope([finding], path="C:/repo")
    sink_res = extract_sink_candidates(req, env)
    sink = sink_res.sink_candidates[0]
    meta = sink_res.sink_metadata[sink.sink_id]
    man = sink_res.artifact_manifests[0]
    evd = sink_res.analysis_evidence_records[0]

    bad_json = "{not-valid-json"
    bad_bytes = bad_json.encode("utf-8")
    bad_hash = hashlib.sha256(bad_bytes).hexdigest()
    bad_man = man.model_copy(
        update={"content": bad_json, "sha256_hash": bad_hash, "size_bytes": len(bad_bytes)}
    )
    bad_evd = evd.model_copy(update={"sha256_hash": bad_hash, "size_bytes": len(bad_bytes)})
    assert verify_sink_evidence_integrity(bad_evd, bad_man) is False

    with pytest.raises(ValueError):
        _repackage_sink_evidence(sink=sink, meta=meta, manifest=bad_man, record=bad_evd)

    tampered_man = man.model_copy(update={"sha256_hash": "0" * 64})
    with pytest.raises(ValueError):
        _repackage_sink_evidence(sink=sink, meta=meta, manifest=tampered_man, record=evd)


def test_template_safety_fails_closed_detects_unescaped_engines_and_is_linear(
    tmp_path: Path,
) -> None:
    views = tmp_path / "views"
    views.mkdir()
    (views / "safe.ejs").write_text("<h1><%= user %></h1>", encoding="utf-8")
    (views / "pug_bad_eq.pug").write_text("p!= userHtml\n", encoding="utf-8")
    (views / "pug_bad_interp.pug").write_text("p Hello !{userHtml}\n", encoding="utf-8")
    (views / "pug_ok.pug").write_text("p= user\n", encoding="utf-8")
    (views / "hbs_bad.hbs").write_text("<div>{{{userHtml}}}</div>", encoding="utf-8")
    (views / "hbs_ok.hbs").write_text("<div>{{user}}</div>", encoding="utf-8")
    (views / "njk_bad.njk").write_text("<div>{{ userHtml | safe }}</div>", encoding="utf-8")
    (views / "njk_ok.njk").write_text("<div>{{ user }}</div>", encoding="utf-8")
    (views / "huge.ejs").write_text("<%= x %>" * 100_000, encoding="utf-8")  # > 512KB

    (tmp_path / "templates").mkdir()
    (tmp_path / "templates" / "safe.html").write_text("<p>{{ name }}</p>", encoding="utf-8")
    (tmp_path / "templates" / "script_dos.html").write_text(
        "<script>" * 25_000, encoding="utf-8"  # 200KB repeated unclosed <script>
    )

    (tmp_path / "app.js").write_text(
        "function f1(req, res) { res.render(req.query.view, {}); }\n"
        "function f2(req, res) { res.render('missing', {}); }\n"
        "function f3(req, res) { res.render('huge', {}); }\n"
        "function f4(req, res) { res.render('pug_bad_eq', {}); }\n"
        "function f5(req, res) { res.render('pug_bad_interp', {}); }\n"
        "function f6(req, res) { res.render('hbs_bad', {}); }\n"
        "function f7(req, res) { res.render('njk_bad', {}); }\n"
        "function f8(req, res) { res.render('safe', {}); }\n"
        "function f9(req, res) { res.render('pug_ok', {}); }\n"
        "function f10(req, res) { res.render('hbs_ok', {}); }\n"
        "function f11(req, res) { res.render('njk_ok', {}); }\n",
        encoding="utf-8",
    )
    (tmp_path / "views.py").write_text(
        "def v1(request): return render(request, 'safe.html', {'name': request.GET.get('q')})\n"
        "def v2(request): return render(request, 'script_dos.html', {'q': request.GET.get('q')})\n",
        encoding="utf-8",
    )

    assert check_template_render_safety(tmp_path, "app.js", 1) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 2) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 3) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 4) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 5) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 6) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 7) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 8) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )
    assert check_template_render_safety(tmp_path, "app.js", 9) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )
    assert check_template_render_safety(tmp_path, "app.js", 10) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )
    assert check_template_render_safety(tmp_path, "app.js", 11) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )
    assert check_template_render_safety(tmp_path, "views.py", 1) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )

    t0 = time.perf_counter()
    assert check_template_render_safety(tmp_path, "views.py", 2) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5, f"Template scan took {elapsed:.3f}s (expected < 0.5s)"


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        (r"^\d{1,3}", False),
        (r"^\d+\s", False),
        (r"^\d+\D", False),
        (r"/^\d+$/m", False),
        (r"/^\d+$/im", False),
        (r"(?m)^\d+$", False),
        (r"^\d+$|.*", False),
        (r"^\d+$", True),
        (r"^\d+\Z", True),
        (r"^\d{1,3}$", True),
        (r"/^\d+$/", True),
        (r"/^[a-zA-Z0-9_-]+$/i", True),
    ],
)
def test_regex_guard_is_strict_requires_full_anchor_and_no_multiline(
    pattern: str, expected: bool
) -> None:
    assert _regex_guard_is_strict(pattern) is expected


def test_live_osv_provider_rejects_non_https_and_caps_response_size() -> None:
    with pytest.raises(ValueError):
        LiveOSVCVEProvider(enable_live_osv=True, api_url="http://evil.local/v1/query")
    with pytest.raises(ValueError):
        LiveOSVCVEProvider(enable_live_osv=True, api_url="file:///etc/passwd")

    oversized_body = b"x" * (5 * 1024 * 1024 + 1024)

    def huge_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=oversized_body)

    provider = LiveOSVCVEProvider(
        enable_live_osv=True,
        transport=httpx.MockTransport(huge_handler),
    )
    advs = asyncio.run(provider.aquery_by_product("sequelize", "sequelize"))
    assert any(a.cve_id == "CVE-2023-22578" for a in advs)
    assert any(
        "exceeded" in w.lower() or "size" in w.lower() or "byte" in w.lower()
        for w in provider.warnings
    )


def test_cached_osv_provider_handles_recursion_error_and_oversized_json(tmp_path: Path) -> None:
    nested = tmp_path / "deep.json"
    nested.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    with pytest.raises(CVEProviderError):
        CachedOSVCVEProvider(cache_path=nested)

    huge = tmp_path / "huge.json"
    huge.write_text(json.dumps({"pad": "a" * (16 * 1024 * 1024 + 100)}), encoding="utf-8")
    with pytest.raises(CVEProviderError):
        CachedOSVCVEProvider(cache_path=huge)

    # Default bundled cache still resolves cleanly.
    default_provider = CachedOSVCVEProvider()
    match_kind, entry = default_provider.resolve_product("sequelize", TechnologyCategory.FRAMEWORK)
    assert entry is not None and match_kind is not None


def test_trace_parser_unquoted_dotted_secret_redacted_while_member_expr_preserved() -> None:
    dotted_clean, dotted_redacted = sanitize_sink_text(
        "api_key=tok123.xyz789secret",
        "src/app.py",
    )
    assert dotted_redacted is True
    assert dotted_clean is not None
    assert "tok123" not in dotted_clean
    assert "xyz789secret" not in dotted_clean

    pw_clean, pw_redacted = sanitize_sink_text("password=p@ss.word123", "src/app.py")
    assert pw_redacted is True
    assert pw_clean is not None
    assert "p@ss" not in pw_clean
    assert "word123" not in pw_clean

    expr_clean, expr_redacted = sanitize_sink_text("token = req.query.token", "src/app.py")
    assert expr_redacted is False
    assert expr_clean == "token = req.query.token"

    env_clean, env_redacted = sanitize_sink_text(
        'api_key = os.environ.get("API_KEY")', "src/app.py"
    )
    assert env_redacted is False
    assert env_clean == 'api_key = os.environ.get("API_KEY")'

    this_clean, this_redacted = sanitize_sink_text("secret = this.secret", "src/app.py")
    assert this_redacted is False
    assert this_clean == "secret = this.secret"


def test_template_safety_dynamic_render_does_not_bleed_into_adjacent_safe_render(
    tmp_path: Path,
) -> None:
    views = tmp_path / "views"
    views.mkdir()
    (views / "safe.ejs").write_text("<h1><%= user %></h1>", encoding="utf-8")
    (tmp_path / "app.js").write_text(
        "function handler(req, res) {\n"
        "  res.render(req.query.view, {});\n"
        "  res.render('safe', {});\n"
        "}\n",
        encoding="utf-8",
    )
    assert check_template_render_safety(tmp_path, "app.js", 2) == (False, None)
    assert check_template_render_safety(tmp_path, "app.js", 3) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ('if not re.match(r"^\\d+$", x, re.MULTILINE):\n    return None\n', set()),
        ('if not re.match(r"^\\d+$", x, flags=re.M):\n    return None\n', set()),
        ('if not re.match(r"^\\d+$", x, flags=re.I | re.M):\n    return None\n', set()),
        ('if not re.fullmatch(r"^\\d+$", x, flags=dyn_flags):\n    return None\n', set()),
        ('if not re.match(r"^\\d+$", x, 8):\n    return None\n', set()),
        ('if not re.match(r"^\\d+$", x, re.IGNORECASE):\n    return None\n', {"x"}),
        ('if not re.fullmatch(r"^\\d+$", x):\n    return None\n', {"x"}),
    ],
)
def test_python_tracer_regex_guard_rejects_multiline_and_dynamic_flags(
    code: str, expected: set[str]
) -> None:
    import ast

    if_node = ast.parse(code).body[0]
    assert isinstance(if_node, ast.If)
    assert _py_check_guard_vars(if_node) == expected


def test_template_safety_detects_handlebars_ampersand_unescaped(tmp_path: Path) -> None:
    views = tmp_path / "views"
    views.mkdir()
    (views / "hbs_amp.hbs").write_text("<div>{{& userHtml}}</div>", encoding="utf-8")
    (tmp_path / "app.js").write_text(
        "function handler(req, res) { res.render('hbs_amp', {}); }\n",
        encoding="utf-8",
    )
    assert check_template_render_safety(tmp_path, "app.js", 1) == (False, None)
