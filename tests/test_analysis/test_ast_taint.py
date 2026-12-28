"""Unit and end-to-end integration tests for intra-procedural AST taint tracing (Step 2)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from test_analysis.fixtures import (
    FIXED_TIME,
    make_endpoint,
    make_evidence_record,
    make_opengrep_envelope,
    make_opengrep_finding,
    make_scope_rules,
)
from websecuritycheck.analysis import (
    PINNED_CLOUDFLARE_RULESET_SHA256,
    REVIEWED_AST_TAINT_PRODUCER,
    REVIEWED_CLOUDFLARE_RULESET_ENTRY,
    REVIEWED_STATIC_ROUTE_PRODUCER,
    CorrelationKind,
    CorrelationStatus,
    CorrelationTrustPolicy,
    FlowTrust,
    correlate_evidence,
    extract_input_candidates,
    extract_route_bindings,
    extract_sink_candidates,
    trace_intraprocedural_sink_taint,
    verify_sink_evidence_integrity,
)
from websecuritycheck.domain.analysis_models import (
    Module2AnalysisRequest,
    Module2Output,
    SinkKind,
    SinkRelationship,
    validate_module2_handoff,
)
from websecuritycheck.domain.enums import (
    ArtifactType,
    InputLocation,
    TestingMode,
)
from websecuritycheck.domain.models import Id, ObservedParameter, TargetModel

CLOUDFLARE_TARGETS_ROOT = (
    Path(__file__).resolve().parents[2] / "test-targets" / "cloudflare" / "targets"
)
RULESET_FIXTURES_ROOT = (
    Path(__file__).resolve().parents[2]
    / "tests"
    / "test_analysis"
    / "sample_sources"
    / "cloudflare_injection"
)


def _git_init_and_commit(repo_dir: Path) -> str:
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True)
    subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo_dir, check=True)
    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, check=True, capture_output=True, text=True
    )
    return rev.stdout.strip()


@pytest.fixture
def tmp_path():
    with tempfile.TemporaryDirectory(prefix="m2_ast_taint_") as td:
        yield Path(td).resolve()


# ---------------------------------------------------------------------------
# 1. Cloudflare API target AST backward slicing (line ordering & JSON fields)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not (CLOUDFLARE_TARGETS_ROOT / "api" / "src" / "index.js").exists(),
    reason="Cloudflare api target not present",
)
def test_ast_taint_on_cloudflare_api_target() -> None:
    api_root = CLOUDFLARE_TARGETS_ROOT / "api"

    # Sink 1: GET /api/users (line 73), guard at line 75 comes AFTER sink -> stays tainted!
    res_users = trace_intraprocedural_sink_taint(
        api_root,
        file_path="src/index.js",
        sink_line=73,
        sink_kind=SinkKind.SQL_QUERY,
        handler_span=(65, 83),
    )
    assert res_users.has_taint_flow is True
    assert res_users.is_sanitized_or_parameterized is False
    assert len(res_users.resolved_sources) == 1
    assert res_users.resolved_sources[0].location == InputLocation.QUERY
    assert res_users.resolved_sources[0].parameter_name == "id"
    assert res_users.resolved_sources[0].source_line == 69

    # Sink 2: POST /api/search (line 125) reads body.keyword; filters.* never reach sink!
    res_search = trace_intraprocedural_sink_taint(
        api_root,
        file_path="src/index.js",
        sink_line=125,
        sink_kind=SinkKind.SQL_QUERY,
        handler_span=(104, 148),
    )
    assert res_search.has_taint_flow is True
    assert len(res_search.resolved_sources) == 1
    assert res_search.resolved_sources[0].location == InputLocation.JSON_BODY
    assert res_search.resolved_sources[0].parameter_name == "keyword"
    assert res_search.resolved_sources[0].accessor_snippet == "body.keyword"
    assert "filters.category" not in {s.parameter_name for s in res_search.resolved_sources}
    assert "filters.minPrice" not in {s.parameter_name for s in res_search.resolved_sources}
    # filters.category / filters.minPrice also appear strictly AFTER line 125
    assert "filters.category" not in res_search.candidate_input_names_in_handler
    assert "filters.minPrice" not in res_search.candidate_input_names_in_handler
    assert "keyword" in res_search.candidate_input_names_in_handler


@pytest.mark.skipif(
    not (CLOUDFLARE_TARGETS_ROOT / "basic" / "src" / "index.js").exists(),
    reason="Cloudflare basic target not present",
)
def test_ast_taint_on_cloudflare_basic_target() -> None:
    basic_root = CLOUDFLARE_TARGETS_ROOT / "basic"

    # new Function(rawQuery) at line 145
    res_search = trace_intraprocedural_sink_taint(
        basic_root,
        file_path="src/index.js",
        sink_line=145,
        sink_kind=SinkKind.CODE_EVAL,
        handler_span=(138, 166),
    )
    assert res_search.has_taint_flow is True
    assert res_search.resolved_sources[0].location == InputLocation.QUERY
    assert res_search.resolved_sources[0].parameter_name == "q"

    # childProcess.exec(rawComment) at line 281
    res_form = trace_intraprocedural_sink_taint(
        basic_root,
        file_path="src/index.js",
        sink_line=281,
        sink_kind=SinkKind.OS_COMMAND,
        handler_span=(269, 288),
    )
    assert res_form.has_taint_flow is True
    assert res_form.resolved_sources[0].location == InputLocation.FORM
    assert res_form.resolved_sources[0].parameter_name == "comment"


def test_ast_taint_handles_parameterized_bind_and_pre_sink_guards(tmp_path: Path) -> None:
    src = tmp_path / "worker.js"
    src.write_text(
        """export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const idMatch = path.match(/^\\/items\\/([^/]+)$/);

    if (path === "/safe-bind") {
      const uid = url.searchParams.get("uid");
      return await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(uid).first();
    }
    if (path === "/safe-guard") {
      const gid = url.searchParams.get("gid");
      if (!/^\\d+$/.test(gid)) { return new Response("bad", { status: 400 }); }
      return await env.DB.prepare(`SELECT * FROM items WHERE id = ${gid}`).all();
    }
    if (path === "/unsafe-destruct") {
      const body = await request.json();
      const { keyword, filters: { category } } = body;
      const sql = "SELECT * FROM items WHERE cat = '" + category + "'";
      return await env.DB.prepare(sql).all();
    }
    if (idMatch) {
      const rawId = idMatch[1];
      return await env.DB.prepare(`SELECT * FROM items WHERE id = ${rawId}`).all();
    }
  }
};
""",
        encoding="utf-8",
    )

    # 1. Safe .prepare("... ?").bind(...)
    res_bind = trace_intraprocedural_sink_taint(
        tmp_path, file_path="worker.js", sink_line=9, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_bind.has_taint_flow is False
    assert res_bind.is_sanitized_or_parameterized is True

    # 2. Safe pre-sink numeric regex guard
    res_guard = trace_intraprocedural_sink_taint(
        tmp_path, file_path="worker.js", sink_line=14, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_guard.has_taint_flow is False
    assert res_guard.is_sanitized_or_parameterized is True

    # 3. Nested object destructuring { keyword, filters: { category } } -> filters.category only
    res_destr = trace_intraprocedural_sink_taint(
        tmp_path, file_path="worker.js", sink_line=20, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_destr.has_taint_flow is True
    assert len(res_destr.resolved_sources) == 1
    assert res_destr.resolved_sources[0].location == InputLocation.JSON_BODY
    assert res_destr.resolved_sources[0].parameter_name == "filters.category"
    assert res_destr.resolved_sources[0].accessor_snippet == "body.filters.category"

    # 4. Path capture match[1] mapped via route_path="/items/{item_id}"
    res_path = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="worker.js",
        sink_line=24,
        sink_kind=SinkKind.SQL_QUERY,
        route_path="/items/{item_id}",
    )
    assert res_path.has_taint_flow is True
    assert res_path.resolved_sources[0].location == InputLocation.PATH
    assert res_path.resolved_sources[0].parameter_name == "item_id"


def test_python_ast_taint_slicing_and_guards(tmp_path: Path) -> None:
    app = tmp_path / "app.py"
    app.write_text(
        """import re

def unsafe_search(request, cursor):
    payload = request.get_json()
    cat = payload["filters"]["category"]
    sql = f"SELECT * FROM items WHERE category = '{cat}'"
    cursor.execute(sql)

def safe_param(request, cursor):
    q = request.args.get("q")
    cursor.execute("SELECT * FROM items WHERE name = %s", (q,))

def safe_guarded(request, cursor):
    uid = request.args.get("uid")
    if not re.match(r"^\\d+$", uid):
        return "bad"
    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")
""",
        encoding="utf-8",
    )

    res_unsafe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.py", sink_line=7, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_unsafe.has_taint_flow is True
    assert res_unsafe.resolved_sources[0].location == InputLocation.JSON_BODY
    assert res_unsafe.resolved_sources[0].parameter_name == "filters.category"

    res_param = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.py", sink_line=11, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_param.has_taint_flow is False
    assert res_param.is_sanitized_or_parameterized is True

    res_guard = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.py", sink_line=17, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_guard.has_taint_flow is False
    assert res_guard.is_sanitized_or_parameterized is True


# ---------------------------------------------------------------------------
# 2. End-to-End Correlation on Real API Worker (HYP-001/002 -> VERIFIED, filters -> Pruned)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not (CLOUDFLARE_TARGETS_ROOT / "api" / "src" / "index.js").exists(),
    reason="Cloudflare api target not present",
)
def test_end_to_end_ast_enrichment_and_correlation_on_api_worker(tmp_path: Path) -> None:
    repo = tmp_path / "api_repo"
    shutil.copytree(CLOUDFLARE_TARGETS_ROOT / "api", repo)
    rev = _git_init_and_commit(repo)

    ep_users = make_endpoint(
        origin="https://api.lab.local",
        path="/api/users",
        method="GET",
        observed_parameters=[
            ObservedParameter(
                name="id",
                location=InputLocation.QUERY,
                evidence_refs=[Id("EVD-001")],
            )
        ],
    )
    ep_search = make_endpoint(
        origin="https://api.lab.local",
        path="/api/search",
        method="POST",
        observed_parameters=[
            ObservedParameter(
                name="keyword",
                location=InputLocation.JSON_BODY,
                evidence_refs=[Id("EVD-001")],
            ),
            ObservedParameter(
                name="filters.category",
                location=InputLocation.JSON_BODY,
                evidence_refs=[Id("EVD-001")],
            ),
            ObservedParameter(
                name="filters.minPrice",
                location=InputLocation.JSON_BODY,
                evidence_refs=[Id("EVD-001")],
            ),
        ],
    )
    evd1 = make_evidence_record("EVD-001", artifact_type=ArtifactType.HTTP_RAW_EXCHANGE)
    tm = TargetModel(
        target_id=Id("TGT-001"),
        assessment_id=Id("ASM-001"),
        last_updated=FIXED_TIME,
        endpoints=[ep_users, ep_search],
    )
    req = Module2AnalysisRequest(
        target_model=tm,
        observations=[],
        evidence_records=[evd1],
        source_repo_path=str(repo.resolve()),
    )
    req.target_model.scope_rules = make_scope_rules(
        testing_mode=TestingMode.WHITEBOX,
        source_repository_ref=str(repo.resolve()),
    )

    # Simulate Opengrep findings WITHOUT traces (plus 'requires login' placeholder on snippet!)
    f_users = make_opengrep_finding(
        rule_id="cloudflare-workers.tainted-d1-sql-injection",
        file="src/index.js",
        start_line=73,
        end_line=73,
        snippet="requires login",
        dataflow_trace=None,
    )
    # And simulate Opengrep finding with coarse `await request.json()` trace on /api/search
    f_search = make_opengrep_finding(
        rule_id="cloudflare-workers.tainted-d1-sql-injection",
        file="src/index.js",
        start_line=125,
        end_line=125,
        snippet="await db.prepare(searchSql).all();",
        dataflow_trace={
            "taint_source": [
                "CliLoc",
                [
                    {"path": "src/index.js", "start": {"line": 114, "col": 16}},
                    "await request.json()",
                ],
            ],
            "intermediate_vars": [
                {
                    "location": {"path": "src/index.js", "start": {"line": 114, "col": 9}},
                    "content": "body",
                }
            ],
            "taint_sink": [
                "CliLoc",
                [
                    {"path": "src/index.js", "start": {"line": 125, "col": 7}},
                    "db.prepare(searchSql)",
                ],
            ],
        },
    )
    env = make_opengrep_envelope([f_users, f_search], path=str(repo.resolve()))
    env["data"].update(
        {
            "ruleset_sha256": PINNED_CLOUDFLARE_RULESET_SHA256,
            "source_revision": rev,
            "source_repository_ref": str(repo.resolve()),
            "execution_ref": "EXEC-901",
        }
    )

    inp_res = extract_input_candidates(req)
    sink_res = extract_sink_candidates(req, opengrep_payload=env, enable_ast_taint=True)

    assert len(sink_res.sink_candidates) == 2
    # "requires login" was stripped and replaced with actual code line!
    assert sink_res.sink_candidates[0].snippet is not None
    assert "requires login" not in sink_res.sink_candidates[0].snippet.lower()
    assert all(sc.has_static_taint_flow for sc in sink_res.sink_candidates)
    for rec, man in zip(
        sink_res.analysis_evidence_records, sink_res.artifact_manifests, strict=False
    ):
        assert verify_sink_evidence_integrity(rec, man)

    route_res = extract_route_bindings(
        req,
        existing_evidence_ids={
            e.evidence_id for e in [*req.evidence_records, *sink_res.analysis_evidence_records]
        },
    )
    req_full = req.model_copy(
        update={"evidence_records": [*req.evidence_records, *route_res.analysis_evidence_records]}
    )

    # First verify fail-closed when trusted_taint_producers is EMPTY (line 73 relied on AST taint)
    policy_no_ast = CorrelationTrustPolicy(
        approved_rulesets=(REVIEWED_CLOUDFLARE_RULESET_ENTRY,),
        trusted_route_producers=(REVIEWED_STATIC_ROUTE_PRODUCER,),
    )
    cor_no_ast = correlate_evidence(
        req_full,
        input_result=inp_res,
        sink_result=sink_res,
        route_binding_artifacts=route_res.route_binding_artifacts,
        trust_policy=policy_no_ast,
    )
    users_scope_untrusted = next(s for s in cor_no_ast.sink_scopes if s.sink_id == "SNK-001")
    assert users_scope_untrusted.flow_trust == FlowTrust.UNTRUSTED_TAINT

    # Now with REVIEWED_AST_TAINT_PRODUCER trusted -> BOTH id & keyword become INPUT_SINK VERIFIED!
    policy_trusted = CorrelationTrustPolicy(
        approved_rulesets=(REVIEWED_CLOUDFLARE_RULESET_ENTRY,),
        trusted_route_producers=(REVIEWED_STATIC_ROUTE_PRODUCER,),
        trusted_taint_producers=(REVIEWED_AST_TAINT_PRODUCER,),
    )
    cor_res = correlate_evidence(
        req_full,
        input_result=inp_res,
        sink_result=sink_res,
        route_binding_artifacts=route_res.route_binding_artifacts,
        trust_policy=policy_trusted,
    )

    input_by_id = {i.input_id: i for i in inp_res.inputs}
    input_sink_recs = [r for r in cor_res.records if r.kind == CorrelationKind.INPUT_SINK]
    endpoint_sink_recs = [r for r in cor_res.records if r.kind == CorrelationKind.ENDPOINT_SINK]

    assert len(input_sink_recs) == 2
    assert len(endpoint_sink_recs) == 0
    matched_params = {
        input_by_id[r.input_ref].parameter_name for r in input_sink_recs if r.input_ref
    }
    assert matched_params == {"id", "keyword"}
    assert all(r.status == CorrelationStatus.VERIFIED for r in input_sink_recs)
    assert all(
        r.sink_relationship == SinkRelationship.STATIC_TAINT_FLOW_FOUND for r in input_sink_recs
    )

    # Full handoff validates cleanly
    output = Module2Output(
        assessment_id=req.target_model.assessment_id,
        target_id=req.target_model.target_id,
        generated_at=datetime.now(UTC),
        analysis_evidence_records=[
            *sink_res.analysis_evidence_records,
            *route_res.analysis_evidence_records,
        ],
        inputs=list(inp_res.inputs),
        sink_candidates=list(sink_res.sink_candidates),
    )
    validate_module2_handoff(output, req)


# ---------------------------------------------------------------------------
# 3. Fallback ENDPOINT_SINK carries candidate_input_names_in_handler & code slice
# ---------------------------------------------------------------------------


def test_fallback_endpoint_sink_attaches_handler_candidates_and_slice(tmp_path: Path) -> None:
    repo = tmp_path / "interproc_repo"
    (repo / "src").mkdir(parents=True)
    # Interprocedural helper obscures def-use edge so intra-procedural falls back to ENDPOINT_SINK,
    # yet AST still observes `keyword` BEFORE sink and excludes `postFilter` AFTER sink!
    (repo / "src" / "index.js").write_text(
        """function runHelper(val) {
  return val;
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (path === "/items" && request.method === "POST") {
      const body = await request.json();
      const k = body.keyword;
      const q = runHelper("SELECT * FROM items WHERE k = " + runHelper(k));
      await env.DB.prepare(q).all();
      if (body.postFilter) {
        return Response.json({ filtered: true });
      }
      return Response.json({ ok: true });
    }
  }
};
""",
        encoding="utf-8",
    )
    rev = _git_init_and_commit(repo)

    ep = make_endpoint(
        origin="https://api.lab.local",
        path="/items",
        method="POST",
        observed_parameters=[
            ObservedParameter(
                name="keyword", location=InputLocation.JSON_BODY, evidence_refs=[Id("EVD-001")]
            ),
            ObservedParameter(
                name="postFilter", location=InputLocation.JSON_BODY, evidence_refs=[Id("EVD-001")]
            ),
        ],
    )
    evd1 = make_evidence_record("EVD-001", artifact_type=ArtifactType.HTTP_RAW_EXCHANGE)
    tm = TargetModel(
        target_id=Id("TGT-001"),
        assessment_id=Id("ASM-001"),
        last_updated=FIXED_TIME,
        endpoints=[ep],
    )
    req = Module2AnalysisRequest(
        target_model=tm,
        evidence_records=[evd1],
        source_repo_path=str(repo.resolve()),
    )
    req.target_model.scope_rules = make_scope_rules(
        testing_mode=TestingMode.WHITEBOX,
        source_repository_ref=str(repo.resolve()),
    )

    finding = make_opengrep_finding(
        rule_id="cloudflare-workers.tainted-d1-sql-injection",
        file="src/index.js",
        start_line=12,
        snippet="await env.DB.prepare(q).all();",
        dataflow_trace=None,
    )
    env = make_opengrep_envelope([finding], path=str(repo.resolve()))
    env["data"].update(
        {
            "ruleset_sha256": PINNED_CLOUDFLARE_RULESET_SHA256,
            "source_revision": rev,
            "source_repository_ref": str(repo.resolve()),
            "execution_ref": "EXEC-902",
        }
    )

    inp_res = extract_input_candidates(req)
    sink_res = extract_sink_candidates(req, opengrep_payload=env, enable_ast_taint=True)
    route_res = extract_route_bindings(
        req,
        existing_evidence_ids={
            e.evidence_id for e in [*req.evidence_records, *sink_res.analysis_evidence_records]
        },
    )
    req_full = req.model_copy(
        update={"evidence_records": [*req.evidence_records, *route_res.analysis_evidence_records]}
    )
    policy = CorrelationTrustPolicy(
        approved_rulesets=(REVIEWED_CLOUDFLARE_RULESET_ENTRY,),
        trusted_route_producers=(REVIEWED_STATIC_ROUTE_PRODUCER,),
        trusted_taint_producers=(REVIEWED_AST_TAINT_PRODUCER,),
    )
    cor_res = correlate_evidence(
        req_full,
        input_result=inp_res,
        sink_result=sink_res,
        route_binding_artifacts=route_res.route_binding_artifacts,
        trust_policy=policy,
    )

    ep_sinks = [r for r in cor_res.records if r.kind == CorrelationKind.ENDPOINT_SINK]
    assert len(ep_sinks) == 1
    assert ep_sinks[0].candidate_input_names_in_handler == ("keyword",)
    assert ep_sinks[0].handler_code_slice is not None
    assert "env.DB.prepare(q)" in ep_sinks[0].handler_code_slice


def test_js_and_python_html_output_xss_taint_and_sanitization(tmp_path: Path) -> None:
    js_file = tmp_path / "xss_handler.js"
    js_file.write_text(
        """export function handleSearch(req, res, el) {
  const q = req.query.q;
  res.send("<div>" + q + "</div>");
  el.innerHTML = q;
  res.send(escapeHtml(q));
}
""",
        encoding="utf-8",
    )

    res_send = trace_intraprocedural_sink_taint(
        tmp_path, file_path="xss_handler.js", sink_line=3, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_send.has_taint_flow is True
    assert res_send.resolved_sources[0].parameter_name == "q"
    assert res_send.resolved_sources[0].location == InputLocation.QUERY

    res_dom = trace_intraprocedural_sink_taint(
        tmp_path, file_path="xss_handler.js", sink_line=4, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_dom.has_taint_flow is True
    assert res_dom.resolved_sources[0].parameter_name == "q"

    res_safe_js = trace_intraprocedural_sink_taint(
        tmp_path, file_path="xss_handler.js", sink_line=5, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_safe_js.has_taint_flow is False
    assert res_safe_js.is_sanitized_or_parameterized is True

    py_file = tmp_path / "xss_app.py"
    py_file.write_text(
        """import html

def search_view(request):
    q = request.args.get("q")
    return HTMLResponse(f"<div>{q}</div>")

def safe_view(request):
    q = request.args.get("q")
    return HTMLResponse(html.escape(q))
""",
        encoding="utf-8",
    )

    res_py = trace_intraprocedural_sink_taint(
        tmp_path, file_path="xss_app.py", sink_line=5, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_py.has_taint_flow is True
    assert res_py.resolved_sources[0].parameter_name == "q"

    res_py_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="xss_app.py", sink_line=9, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_py_safe.has_taint_flow is False
    assert res_py_safe.is_sanitized_or_parameterized is True


# ---------------------------------------------------------------------------
# Phase 3B: NoSQLi, SSTI, LDAP/XPath, Indirect Sanitization, FastAPI, DOM, 1-Hop Helpers
# ---------------------------------------------------------------------------


def test_ast_taint_js_nosql_ssti_dom_indirect_sanitizer_and_1hop_helper(tmp_path: Path) -> None:
    js_file = tmp_path / "a05_js.js"
    js_file.write_text(
        """function runQuery(term) {
  return db.query(`SELECT * FROM items WHERE name = '${term}'`);
}

app.get("/helper", (req, res) => {
  const q = req.query.q;
  runQuery(q);
});

app.post("/nosql-vuln", (req, res) => {
  const username = req.body.username;
  users.findOne({ username });
});

app.post("/nosql-safe", (req, res) => {
  const username = String(req.body.username);
  users.findOne({ username });
});

app.post("/nosql-where-vuln", (req, res) => {
  const u = req.body.user;
  users.find({ $where: "this.name == '" + String(u) + "'" });
});

app.post("/ssti-vuln", (req, res) => {
  const tpl = req.body.tpl;
  ejs.render(tpl, { user: "guest" });
});

app.post("/ssti-safe", (req, res) => {
  const q = req.body.q;
  ejs.render("<h1><%= q %></h1>", { q });
});

app.get("/xss-indirect-safe", (req, res) => {
  const safe = escapeHtml(req.query.q);
  res.send(`<div>${safe}</div>`);
});

function renderDom() {
  const hashVal = window.location.hash;
  el.innerHTML = hashVal;
}
""",
        encoding="utf-8",
    )

    # 1-hop intra-file helper tracing
    res_helper = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=2, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_helper.has_taint_flow is True
    assert res_helper.resolved_sources[0].parameter_name == "q"
    assert res_helper.resolved_sources[0].location == InputLocation.QUERY
    assert any("call_arg: runQuery(term)" in step for step in res_helper.dataflow_steps)

    # NoSQLi vulnerable (object shorthand) vs safe (String coercion) vs $where (still vulnerable)
    res_nosql = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=12, sink_kind=SinkKind.NOSQL_QUERY
    )
    assert res_nosql.has_taint_flow is True
    assert res_nosql.resolved_sources[0].parameter_name == "username"

    res_nosql_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=17, sink_kind=SinkKind.NOSQL_QUERY
    )
    assert res_nosql_safe.has_taint_flow is False
    assert res_nosql_safe.is_sanitized_or_parameterized is True

    res_nosql_where = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=22, sink_kind=SinkKind.NOSQL_QUERY
    )
    assert res_nosql_where.has_taint_flow is True
    assert res_nosql_where.resolved_sources[0].parameter_name == "user"

    # SSTI vulnerable vs static template safe
    res_ssti = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=27, sink_kind=SinkKind.TEMPLATE_RENDER
    )
    assert res_ssti.has_taint_flow is True
    assert res_ssti.resolved_sources[0].parameter_name == "tpl"

    res_ssti_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=32, sink_kind=SinkKind.TEMPLATE_RENDER
    )
    assert res_ssti_safe.has_taint_flow is False
    assert res_ssti_safe.is_sanitized_or_parameterized is True

    # Indirect sanitizer propagation bugfix (variable holds sanitized value)
    res_xss_indirect = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=37, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_xss_indirect.has_taint_flow is False
    assert res_xss_indirect.is_sanitized_or_parameterized is True

    # Browser DOM XSS source
    res_dom = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_js.js", sink_line=42, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_dom.has_taint_flow is True
    assert res_dom.resolved_sources[0].location == InputLocation.DOM
    assert res_dom.resolved_sources[0].parameter_name == "hash"


def test_ast_taint_python_nosql_ssti_ldap_subprocess_fastapi_and_1hop_helper(
    tmp_path: Path,
) -> None:
    py_file = tmp_path / "a05_py.py"
    py_file.write_text(
        """import html
import subprocess

def run_sql_helper(term):
    cursor.execute(f"SELECT * FROM t WHERE name = '{term}'")

@app.route("/helper")
def helper_route():
    q = request.args.get("q")
    run_sql_helper(term=q)

@app.route("/nosql-vuln")
def nosql_vuln():
    u = request.args.get("user")
    col.find({"$where": f"this.name == '{u}'"})

@app.route("/nosql-safe")
def nosql_safe():
    uid = ObjectId(request.args.get("id"))
    col.find_one({"_id": uid})

@app.route("/ssti-vuln")
def ssti_vuln():
    tpl = request.args.get("tpl")
    return render_template_string(f"<h1>{tpl}</h1>")

@app.route("/ssti-safe")
def ssti_safe():
    name = request.args.get("name")
    return render_template("index.html", name=name)

@app.route("/ldap-vuln")
def ldap_vuln():
    uid = request.args.get("uid")
    conn.search(search_base="dc=lab", search_filter=f"(uid={uid})")

@app.route("/ldap-safe")
def ldap_safe():
    uid = escape_filter_chars(request.args.get("uid"))
    conn.search(search_base="dc=lab", search_filter=f"(uid={uid})")

@app.route("/cmd-safe")
def cmd_safe():
    host = request.args.get("host")
    subprocess.run(["ping", "-c", "1", host], shell=False)

@app.route("/xss-indirect-safe")
def xss_indirect_safe():
    safe = html.escape(request.args.get("name"))
    return Markup(f"<p>{safe}</p>")

@router.get("/items/{item_id}")
def get_item(item_id: str, q: str = Query(...)):
    cursor.execute(f"SELECT * FROM items WHERE id = '{item_id}' AND q = '{q}'")
""",
        encoding="utf-8",
    )

    # 1-hop Python helper with keyword argument
    res_helper = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=5, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_helper.has_taint_flow is True
    assert res_helper.resolved_sources[0].parameter_name == "q"
    assert any("call_arg: run_sql_helper(term)" in step for step in res_helper.dataflow_steps)

    # NoSQLi vuln vs safe
    res_nosql = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=15, sink_kind=SinkKind.NOSQL_QUERY
    )
    assert res_nosql.has_taint_flow is True
    assert res_nosql.resolved_sources[0].parameter_name == "user"

    res_nosql_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=20, sink_kind=SinkKind.NOSQL_QUERY
    )
    assert res_nosql_safe.has_taint_flow is False
    assert res_nosql_safe.is_sanitized_or_parameterized is True

    # SSTI vuln vs static render_template safe
    res_ssti = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=25, sink_kind=SinkKind.TEMPLATE_RENDER
    )
    assert res_ssti.has_taint_flow is True
    assert res_ssti.resolved_sources[0].parameter_name == "tpl"

    res_ssti_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=30, sink_kind=SinkKind.TEMPLATE_RENDER
    )
    assert res_ssti_safe.has_taint_flow is False
    assert res_ssti_safe.is_sanitized_or_parameterized is True

    # LDAP kwarg vuln vs escape_filter_chars safe
    res_ldap = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=35, sink_kind=SinkKind.LDAP_OR_XPATH
    )
    assert res_ldap.has_taint_flow is True
    assert res_ldap.resolved_sources[0].parameter_name == "uid"

    res_ldap_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=40, sink_kind=SinkKind.LDAP_OR_XPATH
    )
    assert res_ldap_safe.has_taint_flow is False
    assert res_ldap_safe.is_sanitized_or_parameterized is True

    # Safe subprocess argv list without shell=True
    res_cmd_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=45, sink_kind=SinkKind.OS_COMMAND
    )
    assert res_cmd_safe.has_taint_flow is False
    assert res_cmd_safe.is_sanitized_or_parameterized is True

    # Indirect Python HTML sanitization bugfix
    res_xss_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=50, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_xss_safe.has_taint_flow is False
    assert res_xss_safe.is_sanitized_or_parameterized is True

    # FastAPI route parameters (PATH + Query)
    res_fastapi = trace_intraprocedural_sink_taint(
        tmp_path, file_path="a05_py.py", sink_line=54, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_fastapi.has_taint_flow is True
    by_name = {s.parameter_name: s for s in res_fastapi.resolved_sources}
    assert by_name["item_id"].location == InputLocation.PATH
    assert by_name["q"].location == InputLocation.QUERY

    # FastAPI DI annotations (BackgroundTasks, AsyncSession) are NOT treated as HTTP inputs.
    di_file = tmp_path / "fastapi_di.py"
    di_file.write_text(
        """@router.post("/jobs")
async def create_job(bg: BackgroundTasks, db_sess: AsyncSession):
    cursor.execute(f"SELECT * FROM jobs WHERE owner = '{bg}'")
""",
        encoding="utf-8",
    )
    res_di = trace_intraprocedural_sink_taint(
        tmp_path, file_path="fastapi_di.py", sink_line=3, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_di.has_taint_flow is False
    assert "bg" not in res_di.candidate_input_names_in_handler
    assert "db_sess" not in res_di.candidate_input_names_in_handler


def test_accessor_grammar_supports_fastapi_request_alias_and_dom() -> None:
    from websecuritycheck.analysis import AccessorResolution, parse_taint_source_accessor

    acc_req = parse_taint_source_accessor("request.query.q")
    assert acc_req.resolution == AccessorResolution.RESOLVED
    assert acc_req.parameter_name == "q"
    assert InputLocation.QUERY in acc_req.locations

    acc_qp = parse_taint_source_accessor("request.query_params.get('search')")
    assert acc_qp.resolution == AccessorResolution.RESOLVED
    assert acc_qp.parameter_name == "search"
    assert InputLocation.QUERY in acc_qp.locations

    acc_pp = parse_taint_source_accessor("request.path_params['item_id']")
    assert acc_pp.resolution == AccessorResolution.RESOLVED
    assert acc_pp.parameter_name == "item_id"
    assert InputLocation.PATH in acc_pp.locations

    acc_dom = parse_taint_source_accessor("window.location.hash")
    assert acc_dom.resolution == AccessorResolution.RESOLVED
    assert acc_dom.parameter_name == "hash"
    assert InputLocation.DOM in acc_dom.locations


def test_header_output_sink_taint_spec_registered_without_naive_sanitizers() -> None:
    from websecuritycheck.analysis.ast_taint.models import SINK_TAINT_SPECS

    spec = SINK_TAINT_SPECS[SinkKind.HEADER_OUTPUT]
    assert {"setHeader", "header", "redirect"}.issubset(spec.sink_methods)
    assert spec.sanitizers == frozenset()


def test_ast_taint_1hop_return_value_and_local_import_js_ts(tmp_path: Path) -> None:
    # 1. Same-file return-value helper + sanitized negative control + 2-hop / recursion guard
    app_js = tmp_path / "app.js"
    app_js.write_text(
        """function buildSql(x) {
  return "SELECT * FROM t WHERE a='" + x + "'";
}

function runSafe(id) {
  db.query("SELECT * FROM t WHERE id=" + id);
}

function h2(z) {
  db.query("SELECT * FROM deep WHERE z='" + z + "'");
}

function h1(y) {
  h2(y);
}

function rec(x) {
  if (x) { return rec(x); }
  db.query("SELECT * FROM rec WHERE x='" + x + "'");
}

app.get("/ret", (req, res) => {
  const sql = buildSql(req.query.q);
  db.query(sql);
});

app.get("/safe", (req, res) => {
  runSafe(parseInt(req.query.id));
});

app.get("/deep", (req, res) => {
  h1(req.query.q);
});
""",
        encoding="utf-8",
    )

    res_ret = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.js", sink_line=24, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_ret.has_taint_flow is True
    assert res_ret.resolved_sources[0].parameter_name == "q"
    assert res_ret.resolved_sources[0].location == InputLocation.QUERY

    res_safe = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.js", sink_line=6, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_safe.has_taint_flow is False
    assert res_safe.is_sanitized_or_parameterized is True

    res_2hop = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.js", sink_line=10, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_2hop.has_taint_flow is True
    assert res_2hop.resolved_sources[0].parameter_name == "q"

    res_2hop_capped = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="app.js",
        sink_line=10,
        sink_kind=SinkKind.SQL_QUERY,
        max_hop_depth=1,
    )
    assert res_2hop_capped.has_taint_flow is False

    res_rec = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.js", sink_line=19, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_rec.has_taint_flow is False

    # 2. Cross-file local import 1-hop helper (routes/search.js -> helpers/db.js)
    (tmp_path / "helpers").mkdir()
    (tmp_path / "routes").mkdir()
    (tmp_path / "helpers" / "db.js").write_text(
        """function runQuery(term) {
  db.query("SELECT * FROM items WHERE name = '" + term + "'");
}
module.exports = { runQuery };
""",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "search.js").write_text(
        """const { runQuery } = require("../helpers/db");
app.get("/search", (req, res) => {
  runQuery(req.query.term);
});
""",
        encoding="utf-8",
    )

    res_cross = trace_intraprocedural_sink_taint(
        tmp_path, file_path="helpers/db.js", sink_line=2, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_cross.has_taint_flow is True
    assert res_cross.resolved_sources[0].source_file == "routes/search.js"
    assert res_cross.resolved_sources[0].parameter_name == "term"
    assert res_cross.resolved_sources[0].location == InputLocation.QUERY


def test_ast_taint_1hop_return_value_and_local_import_python(tmp_path: Path) -> None:
    app_py = tmp_path / "app.py"
    app_py.write_text(
        """import html

def build_sql(x):
    return f"SELECT * FROM t WHERE a='{x}'"

def run_safe(uid):
    cursor.execute(f"SELECT * FROM t WHERE id={uid}")

def render_safe(name):
    return Markup(f"<p>{name}</p>")

@app.route("/ret")
def ret_route():
    sql = build_sql(request.args.get("q"))
    cursor.execute(sql)

@app.route("/safe-int")
def safe_int_route():
    run_safe(int(request.args.get("id")))

@app.route("/safe-html")
def safe_html_route():
    return render_safe(html.escape(request.args.get("name")))
""",
        encoding="utf-8",
    )

    res_ret = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.py", sink_line=15, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_ret.has_taint_flow is True
    assert res_ret.resolved_sources[0].parameter_name == "q"
    assert res_ret.resolved_sources[0].location == InputLocation.QUERY

    res_safe_int = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.py", sink_line=7, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_safe_int.has_taint_flow is False
    assert res_safe_int.is_sanitized_or_parameterized is True

    res_safe_html = trace_intraprocedural_sink_taint(
        tmp_path, file_path="app.py", sink_line=10, sink_kind=SinkKind.HTML_OUTPUT
    )
    assert res_safe_html.has_taint_flow is False
    assert res_safe_html.is_sanitized_or_parameterized is True

    # Cross-file local import 1-hop helper (routes/search.py -> helpers/db.py)
    (tmp_path / "helpers").mkdir(exist_ok=True)
    (tmp_path / "routes").mkdir(exist_ok=True)
    (tmp_path / "helpers" / "db.py").write_text(
        """def run_query(term):
    cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")
""",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "search.py").write_text(
        """from helpers.db import run_query

@app.route("/search")
def search():
    run_query(request.args.get("term"))
""",
        encoding="utf-8",
    )

    res_cross = trace_intraprocedural_sink_taint(
        tmp_path, file_path="helpers/db.py", sink_line=2, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_cross.has_taint_flow is True
    assert res_cross.resolved_sources[0].source_file == "routes/search.py"
    assert res_cross.resolved_sources[0].parameter_name == "term"
    assert res_cross.resolved_sources[0].location == InputLocation.QUERY


def test_ast_taint_cross_file_precision_empty_keys_and_path_normalization(
    tmp_path: Path,
) -> None:
    (tmp_path / "helpers").mkdir()
    (tmp_path / "routes").mkdir()

    # 1. Python cross-file false-match prevention: routes/items.py imports Session (not search)
    #    and calls es.search(...) -> MUST NOT match helpers/db.py:search
    (tmp_path / "helpers" / "db.py").write_text(
        """class Session:
    pass

def search(term):
    cursor.execute(f"SELECT * FROM items WHERE name = '{term}'")
""",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "items.py").write_text(
        """from helpers.db import Session

@app.route("/items")
def items():
    return es.search(request.args.get("q"))
""",
        encoding="utf-8",
    )
    res_py_fp = trace_intraprocedural_sink_taint(
        tmp_path, file_path="./helpers/db.py", sink_line=5, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_py_fp.has_taint_flow is False

    # 2. JS mod.runQuery(...) positive + unrelated import negative + backslash path norm
    (tmp_path / "helpers" / "jsdb.js").write_text(
        """function runQuery(term) {
  db.query("SELECT * FROM items WHERE name = '" + term + "'");
}
module.exports = { runQuery };
""",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "unrelated.js").write_text(
        """const { otherFn } = require("../helpers/jsdb");
function runQuery(x) { return x; }
app.get("/u", (req, res) => {
  runQuery(req.query.unrelated);
});
""",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "mod_caller.js").write_text(
        """const jsdb = require("../helpers/jsdb");
app.get("/m", (req, res) => {
  jsdb.runQuery(req.query.term);
});
""",
        encoding="utf-8",
    )
    res_js_mod = trace_intraprocedural_sink_taint(
        tmp_path, file_path="helpers\\jsdb.js", sink_line=2, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_js_mod.has_taint_flow is True
    sources_by_file = {(s.source_file, s.parameter_name) for s in res_js_mod.resolved_sources}
    assert ("routes/mod_caller.js", "term") in sources_by_file
    assert ("routes/unrelated.js", "unrelated") not in sources_by_file

    # 3. Empty-string accessor keys must not crash with ValidationError (JS & Python)
    (tmp_path / "empty_keys.js").write_text(
        """app.get("/e", (req, res) => {
  const x = req.query[""];
  db.query("SELECT * FROM t WHERE a='" + x + "'");
});
""",
        encoding="utf-8",
    )
    res_empty_js = trace_intraprocedural_sink_taint(
        tmp_path, file_path="empty_keys.js", sink_line=3, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_empty_js.has_taint_flow is False

    (tmp_path / "empty_keys.py").write_text(
        """@app.route("/e")
def empty_route():
    a = request.args.get("")
    b = request.args[""]
    cursor.execute(f"SELECT * FROM t WHERE a='{a}' AND b='{b}'")
""",
        encoding="utf-8",
    )
    res_empty_py = trace_intraprocedural_sink_taint(
        tmp_path, file_path="empty_keys.py", sink_line=5, sink_kind=SinkKind.SQL_QUERY
    )
    assert res_empty_py.has_taint_flow is False

