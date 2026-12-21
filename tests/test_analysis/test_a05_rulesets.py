"""Contract, digest pinning, correlation, and opt-in CLI tests for curated A05 rulesets."""

from __future__ import annotations

import asyncio
import os
import subprocess
import tempfile
from pathlib import Path

import pytest
import yaml

from test_analysis.fixtures import (
    make_endpoint,
    make_opengrep_envelope,
    make_shop_analysis_request_with_scope,
    make_taint_opengrep_finding,
)
from websecuritycheck.analysis import (
    DEFAULT_A05_RULESETS_DIR,
    DEFAULT_CORRELATION_TRUST_POLICY,
    PINNED_COMBINED_A05_RULESET_SHA256,
    PINNED_JS_TS_A05_RULESET_SHA256,
    PINNED_PYTHON_A05_RULESET_SHA256,
    REVIEWED_COMBINED_A05_RULESET_ENTRY,
    REVIEWED_JS_TS_A05_RULESET_ENTRY,
    REVIEWED_PYTHON_A05_RULESET_ENTRY,
    CorrelationKind,
    CorrelationStatus,
    LocalOpengrepAdapter,
    RuleProvenanceStatus,
    build_reviewed_a05_trust_policy,
    correlate_evidence,
    extract_input_candidates,
    extract_route_bindings,
    extract_sink_candidates,
)
from websecuritycheck.analysis.opengrep_adapter import resolve_source_snapshot
from websecuritycheck.analysis.opengrep_adapter.scope import compute_ruleset_sha256
from websecuritycheck.domain.analysis_models import (
    SinkKind,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import InputLocation, TestingMode
from websecuritycheck.domain.models import ObservedParameter

SAMPLE_A05_ROOT = Path(__file__).resolve().parent / "sample_sources" / "a05_injection"


def test_curated_a05_rulesets_yaml_and_pinned_digests_match() -> None:
    js_path = DEFAULT_A05_RULESETS_DIR / "a05-js-ts-injection.yml"
    py_path = DEFAULT_A05_RULESETS_DIR / "a05-python-injection.yml"

    assert js_path.is_file()
    assert py_path.is_file()

    assert compute_ruleset_sha256(js_path) == PINNED_JS_TS_A05_RULESET_SHA256
    assert compute_ruleset_sha256(py_path) == PINNED_PYTHON_A05_RULESET_SHA256
    assert compute_ruleset_sha256(DEFAULT_A05_RULESETS_DIR) == PINNED_COMBINED_A05_RULESET_SHA256

    js_doc = yaml.safe_load(js_path.read_text(encoding="utf-8"))
    py_doc = yaml.safe_load(py_path.read_text(encoding="utf-8"))

    js_rule_ids = {r["id"] for r in js_doc["rules"]}
    py_rule_ids = {r["id"] for r in py_doc["rules"]}

    assert js_rule_ids == {r.rule_id for r in REVIEWED_JS_TS_A05_RULESET_ENTRY.rules}
    assert py_rule_ids == {r.rule_id for r in REVIEWED_PYTHON_A05_RULESET_ENTRY.rules}
    assert (js_rule_ids | py_rule_ids) == {
        r.rule_id for r in REVIEWED_COMBINED_A05_RULESET_ENTRY.rules
    }
    assert all(r["mode"] == "taint" for r in [*js_doc["rules"], *py_doc["rules"]])


def test_default_policy_stays_empty_and_reviewed_a05_policy_verifies_all_subtypes() -> None:
    assert DEFAULT_CORRELATION_TRUST_POLICY.approved_rulesets == ()
    assert DEFAULT_CORRELATION_TRUST_POLICY.trusted_route_producers == ()
    assert DEFAULT_CORRELATION_TRUST_POLICY.trusted_taint_producers == ()

    policy = build_reviewed_a05_trust_policy()
    assert len(policy.approved_rulesets) == 4
    assert policy.trusted_route_producers
    assert policy.trusted_taint_producers

    with tempfile.TemporaryDirectory(prefix="a05_corr_") as tmpdir:
        repo = Path(tmpdir).resolve()
        (repo / "src").mkdir()
        (repo / "app").mkdir()
        (repo / "src" / "items.js").write_text(
            """const express = require("express");
const app = express();
app.post("/api/items", (req, res) => {
  const username = req.body.username;
  usersCollection.findOne({ username });
  const q = req.query.q;
  res.send(`<div>${q}</div>`);
});
""",
            encoding="utf-8",
        )
        (repo / "app" / "views.py").write_text(
            """@app.route("/py/items", methods=["POST"])
def py_items():
    tpl = request.args.get("tpl")
    render_template_string(tpl)
    uid = request.args.get("uid")
    ldap_conn.search("dc=lab", f"(uid={uid})")
""",
            encoding="utf-8",
        )
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)
        snapshot = resolve_source_snapshot(repo)

        ep_js = make_endpoint(
            path="/api/items",
            method="POST",
            observed_parameters=[
                ObservedParameter(
                    name="username",
                    location=InputLocation.JSON_BODY,
                    evidence_refs=["EVD-001"],
                ),
                ObservedParameter(
                    name="q",
                    location=InputLocation.QUERY,
                    evidence_refs=["EVD-001"],
                ),
            ],
        )
        ep_py = make_endpoint(
            path="/py/items",
            method="POST",
            observed_parameters=[
                ObservedParameter(
                    name="tpl",
                    location=InputLocation.QUERY,
                    evidence_refs=["EVD-001"],
                ),
                ObservedParameter(
                    name="uid",
                    location=InputLocation.QUERY,
                    evidence_refs=["EVD-001"],
                ),
            ],
        )
        request = make_shop_analysis_request_with_scope(
            source_repo_path=str(repo),
            source_repository_ref=str(repo),
            testing_mode=TestingMode.WHITEBOX,
        )
        request.target_model.endpoints = [ep_js, ep_py]

        findings = [
            make_taint_opengrep_finding(
                rule_id="websec.js.a05.nosql-injection",
                file="src/items.js",
                start_line=5,
                source_file="src/items.js",
                source_line=4,
                source_snippet="req.body.username",
                sink_snippet="usersCollection.findOne({ username })",
                cwe=["CWE-943: Improper Neutralization of Special Elements in Data Query Logic"],
            ),
            make_taint_opengrep_finding(
                rule_id="websec.js.a05.xss-html-output",
                file="src/items.js",
                start_line=7,
                source_file="src/items.js",
                source_line=6,
                source_snippet="req.query.q",
                sink_snippet="res.send(`<div>${q}</div>`)",
                cwe=["CWE-79: Improper Neutralization of Input During Web Page Generation"],
            ),
            make_taint_opengrep_finding(
                rule_id="websec.py.a05.ssti-template-injection",
                file="app/views.py",
                start_line=4,
                source_file="app/views.py",
                source_line=3,
                source_snippet="request.args.get('tpl')",
                sink_snippet="render_template_string(tpl)",
                cwe=[
                    "CWE-1336: Improper Neutralization of Special Elements "
                    "Used in a Template Engine"
                ],
            ),
            make_taint_opengrep_finding(
                rule_id="websec.py.a05.ldap-injection",
                file="app/views.py",
                start_line=6,
                source_file="app/views.py",
                source_line=5,
                source_snippet="request.args.get('uid')",
                sink_snippet="ldap_conn.search('dc=lab', f'(uid={uid})')",
                cwe=["CWE-90: Improper Neutralization of Special Elements used in an LDAP Query"],
            ),
        ]
        payload = make_opengrep_envelope(findings)
        payload["data"].update(
            {
                "ruleset_sha256": PINNED_COMBINED_A05_RULESET_SHA256,
                "execution_ref": "EXEC-001",
                "source_revision": snapshot.source_revision,
                "source_repository_ref": str(repo),
                "source_repo_path": str(repo),
                "source_tree_sha256": snapshot.tree_sha256,
            }
        )

        input_res = extract_input_candidates(request)
        sink_res = extract_sink_candidates(
            request,
            opengrep_payload=payload,
            existing_evidence_ids={str(e.evidence_id) for e in request.evidence_records},
        )
        route_res = extract_route_bindings(
            request,
            existing_evidence_ids={
                str(e.evidence_id)
                for e in [*request.evidence_records, *sink_res.analysis_evidence_records]
            },
        )
        req_with_routes = request.model_copy(
            update={
                "evidence_records": [
                    *request.evidence_records,
                    *route_res.analysis_evidence_records,
                ]
            }
        )

        assert {s.sink_kind for s in sink_res.sink_candidates} == {
            SinkKind.NOSQL_QUERY,
            SinkKind.TEMPLATE_RENDER,
            SinkKind.LDAP_OR_XPATH,
            SinkKind.HTML_OUTPUT,
        }

        # With default empty policy, sinks remain UNVERIFIED.
        unverified = correlate_evidence(
            req_with_routes,
            input_result=input_res,
            sink_result=sink_res,
            route_binding_artifacts=route_res.route_binding_artifacts,
            trust_policy=DEFAULT_CORRELATION_TRUST_POLICY,
        )
        assert all(
            s.rule_provenance == RuleProvenanceStatus.UNVERIFIED
            for s in unverified.sink_scopes
        )

        # With curated A05 trust policy, all 4 categories are VERIFIED and correlate to inputs.
        corr = correlate_evidence(
            req_with_routes,
            input_result=input_res,
            sink_result=sink_res,
            route_binding_artifacts=route_res.route_binding_artifacts,
            trust_policy=policy,
        )
        assert all(
            s.rule_provenance == RuleProvenanceStatus.VERIFIED for s in corr.sink_scopes
        )
        input_sinks = [r for r in corr.records if r.kind == CorrelationKind.INPUT_SINK]
        assert len(input_sinks) == 4
        assert all(r.status == CorrelationStatus.VERIFIED for r in input_sinks)
        assert {r.vulnerability_category for r in input_sinks} == {
            VulnerabilityCategory.NOSQL_INJECTION,
            VulnerabilityCategory.SSTI,
            VulnerabilityCategory.LDAP_XPATH_ORM_INJECTION,
            VulnerabilityCategory.XSS,
        }


@pytest.mark.skipif(
    os.getenv("RUN_OPENGREP_CLI") != "1",
    reason="Set RUN_OPENGREP_CLI=1 to verify curated A05 rulesets with real opengrep binary",
)
def test_curated_a05_rulesets_live_opengrep_positive_and_negative() -> None:
    adapter = LocalOpengrepAdapter(ruleset_path=str(DEFAULT_A05_RULESETS_DIR))

    def _scan(subpath: str) -> list[dict]:
        # Scan one explicit file per call: the sample tree lives under `tests/`, which
        # Opengrep's default semgrepignore skips when a *directory* target is given,
        # silently yielding zero scanned files and zero findings.
        env = asyncio.run(adapter.analyze(str(SAMPLE_A05_ROOT), subpath=subpath))
        data = env.get("data", {})
        assert data.get("status") == "completed", data
        assert data.get("errors") == [], data.get("errors")
        assert data.get("files_scanned") == 1, (
            f"{subpath}: expected exactly 1 scanned file, got "
            f"{data.get('files_scanned')!r} ({data.get('scanned_files')!r})"
        )
        assert data.get("scanned_files") == [subpath]
        return data.get("findings", [])

    expected = {
        "sql-injection",
        "orm-injection",
        "nosql-injection",
        "command-injection",
        "ssti-template-injection",
        "ldap-injection",
        "xpath-injection",
        "xpath-xml-injection",
        "code-injection",
        "xss-html-output",
        "dom-xss",
        "crlf-injection",
        "argument-injection",
    }
    pos_findings = [*_scan("positive/app.py"), *_scan("positive/app.js")]
    pos_rule_ids = {f.get("rule_id", "").split(".")[-1] for f in pos_findings}
    assert expected.issubset(pos_rule_ids), (
        f"missing rule ids: {sorted(expected - pos_rule_ids)}"
    )
    # The escaped-ejs sanitizer must not swallow unescaped `<%-` output (positive/app.js:39).
    assert any(
        f.get("rule_id", "").endswith("xss-html-output")
        and f.get("file") == "positive/app.js"
        and f.get("start_line") == 39
        for f in pos_findings
    ), "xss-html-output must still fire on ejs.render with unescaped `<%-` template"

    neg_findings = [*_scan("negative/safe.py"), *_scan("negative/safe.js")]
    assert neg_findings == [], [
        (f.get("rule_id"), f.get("file"), f.get("start_line")) for f in neg_findings
    ]


def test_python_a05_ruleset_includes_django_subscript_sources_and_unsafe_yaml() -> None:
    py_path = DEFAULT_A05_RULESETS_DIR / "a05-python-injection.yml"
    py_doc = yaml.safe_load(py_path.read_text(encoding="utf-8"))
    rules_by_id = {r["id"]: r for r in py_doc["rules"]}

    for rule_id in (
        "websec.py.a05.command-injection",
        "websec.py.a05.ssti-template-injection",
        "websec.py.a05.code-injection",
        "websec.py.a05.xss-html-output",
        "websec.py.a05.crlf-injection",
    ):
        sources = [s.get("pattern") for s in rules_by_id[rule_id]["pattern-sources"]]
        assert "request.POST[...]" in sources, f"{rule_id} missing request.POST[...]"
        assert "request.GET[...]" in sources, f"{rule_id} missing request.GET[...]"

    code_raw = py_path.read_text(encoding="utf-8")
    assert "yaml.load(" in code_raw
    assert "SafeLoader" in code_raw
    assert "pickle.loads(" in code_raw


def test_js_ts_a05_ruleset_includes_legacy_nosql_update_and_member_eval() -> None:
    js_path = DEFAULT_A05_RULESETS_DIR / "a05-js-ts-injection.yml"
    raw = js_path.read_text(encoding="utf-8")
    assert "$COL.update($FILTER, ...)" in raw
    assert "$OBJ.eval($CODE)" in raw


def test_a05_rulesets_include_vm_sandbox_and_python_dict_render_patterns() -> None:
    js_path = DEFAULT_A05_RULESETS_DIR / "a05-js-ts-injection.yml"
    py_path = DEFAULT_A05_RULESETS_DIR / "a05-python-injection.yml"
    js_doc = yaml.safe_load(js_path.read_text(encoding="utf-8"))
    py_doc = yaml.safe_load(py_path.read_text(encoding="utf-8"))

    js_code = next(r for r in js_doc["rules"] if r["id"] == "websec.js.a05.code-injection")
    js_sinks_raw = yaml.safe_dump(js_code["pattern-sinks"])
    assert "focus-metavariable: $SANDBOX" in js_sinks_raw
    assert "vm.runInContext($CODE, $SANDBOX, ...)" in js_sinks_raw

    py_xss = next(r for r in py_doc["rules"] if r["id"] == "websec.py.a05.xss-html-output")
    assert "pattern-propagators" in py_xss
    py_prop_raw = yaml.safe_dump(py_xss["pattern-propagators"])
    assert "$DICT[$KEY] = $VAL" in py_prop_raw
    py_sinks_raw = yaml.safe_dump(py_xss["pattern-sinks"])
    assert "render($REQ, $TPL, {$K: $HTML, ...}, ...)" in py_sinks_raw


def test_python_xss_rule_avoids_invalid_double_dict_ellipsis() -> None:
    py_raw = (DEFAULT_A05_RULESETS_DIR / "a05-python-injection.yml").read_text(encoding="utf-8")
    assert "{...," not in py_raw
    policy = build_reviewed_a05_trust_policy()
    assert policy.approved_rulesets
