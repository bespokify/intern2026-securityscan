"""Tests for bounded multi-hop inter-procedural and cross-file JS/TS AST taint."""

from __future__ import annotations

from pathlib import Path

from websecuritycheck.analysis.ast_taint import (
    RepoAstCache,
    trace_intraprocedural_sink_taint,
)
from websecuritycheck.domain.analysis_models import SinkKind
from websecuritycheck.domain.enums import InputLocation


def test_js_ts_3hop_cross_file_route_to_service_to_repo_to_sink(tmp_path: Path) -> None:
    (tmp_path / "db").mkdir()
    (tmp_path / "services").mkdir()
    (tmp_path / "routes").mkdir()

    (tmp_path / "db" / "orderRepo.ts").write_text(
        "export function queryByName(sequelize: any, name: string) {\n"
        "  return sequelize.query(`SELECT * FROM orders WHERE name = '${name}'`);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "services" / "orderService.ts").write_text(
        "import { queryByName } from '../db/orderRepo';\n\n"
        "export function findOrders(sequelize: any, term: string) {\n"
        "  const trimmed = term.trim();\n"
        "  return queryByName(sequelize, trimmed);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "orders.ts").write_text(
        "import { findOrders } from '../services/orderService';\n\n"
        "export function listOrders(req: any, res: any, sequelize: any) {\n"
        "  const q = req.query.q;\n"
        "  return findOrders(sequelize, q);\n"
        "}\n",
        encoding="utf-8",
    )

    cache = RepoAstCache(tmp_path)
    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="db/orderRepo.ts",
        sink_line=2,
        sink_kind=SinkKind.SQL_QUERY,
        ast_cache=cache,
    )

    assert res.has_taint_flow is True
    assert res.is_sanitized_or_parameterized is False
    assert res.hop_count == 2
    assert res.resolved_sources
    src = res.resolved_sources[0]
    assert src.source_file == "routes/orders.ts"
    assert src.parameter_name == "q"
    assert src.location == InputLocation.QUERY
    steps_joined = " | ".join(res.dataflow_steps)
    assert "routes/orders.ts" in steps_joined
    assert "services/orderService.ts" in steps_joined
    assert "db/orderRepo.ts" in steps_joined


def test_js_3hop_cross_file_return_value_helpers_and_barrel_reexport(tmp_path: Path) -> None:
    (tmp_path / "utils").mkdir()
    (tmp_path / "routes").mkdir()

    (tmp_path / "utils" / "text.js").write_text(
        "function normalizeTerm(v) {\n"
        "  return v.trim().toLowerCase();\n"
        "}\n"
        "module.exports = { normalizeTerm };\n",
        encoding="utf-8",
    )
    (tmp_path / "utils" / "sqlBuilder.js").write_text(
        "const { normalizeTerm } = require('./text');\n"
        "function buildSql(raw) {\n"
        "  const clean = normalizeTerm(raw);\n"
        "  return `SELECT * FROM items WHERE name = '${clean}'`;\n"
        "}\n"
        "module.exports = { buildSql };\n",
        encoding="utf-8",
    )
    (tmp_path / "utils" / "index.js").write_text(
        "export { buildSql } from './sqlBuilder';\n",
        encoding="utf-8",
    )
    (tmp_path / "routes" / "search.js").write_text(
        "import { buildSql } from '../utils';\n"
        "function handler(req, db) {\n"
        "  const sql = buildSql(req.query.q);\n"
        "  return db.query(sql);\n"
        "}\n",
        encoding="utf-8",
    )

    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="routes/search.js",
        sink_line=4,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert res.has_taint_flow is True
    assert res.hop_count >= 2
    assert res.resolved_sources[0].parameter_name == "q"
    assert res.resolved_sources[0].location == InputLocation.QUERY


def test_js_class_method_this_and_module_exports_multihop(tmp_path: Path) -> None:
    (tmp_path / "searchService.js").write_text(
        "class SearchService {\n"
        "  search(db, q) {\n"
        "    return this.runRaw(db, q);\n"
        "  }\n"
        "  runRaw(db, x) {\n"
        "    return db.query('SELECT * FROM docs WHERE title = ' + x);\n"
        "  }\n"
        "}\n"
        "module.exports = { SearchService };\n",
        encoding="utf-8",
    )
    (tmp_path / "app.js").write_text(
        "const { SearchService } = require('./searchService');\n"
        "function routeHandler(req, db) {\n"
        "  const svc = new SearchService();\n"
        "  return svc.search(db, req.query.term);\n"
        "}\n",
        encoding="utf-8",
    )

    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="searchService.js",
        sink_line=6,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert res.has_taint_flow is True
    assert res.hop_count >= 2
    assert res.resolved_sources[0].source_file == "app.js"
    assert res.resolved_sources[0].parameter_name == "term"


def test_js_mid_chain_sanitizer_prevents_multihop_false_positive(tmp_path: Path) -> None:
    (tmp_path / "dao.js").write_text(
        "function fetchRow(db, idVal) {\n"
        "  return db.query('SELECT * FROM users WHERE id = ' + idVal);\n"
        "}\n"
        "module.exports = { fetchRow };\n",
        encoding="utf-8",
    )
    (tmp_path / "svc.js").write_text(
        "const { fetchRow } = require('./dao');\n"
        "function loadUser(db, rawId) {\n"
        "  const safeId = parseInt(rawId, 10);\n"
        "  return fetchRow(db, safeId);\n"
        "}\n"
        "module.exports = { loadUser };\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.js").write_text(
        "const { loadUser } = require('./svc');\n"
        "function handler(req, db) {\n"
        "  return loadUser(db, req.query.id);\n"
        "}\n",
        encoding="utf-8",
    )

    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="dao.js",
        sink_line=2,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert res.has_taint_flow is False
    assert res.is_sanitized_or_parameterized is True


def test_js_mutual_recursion_and_depth_budget_cap(tmp_path: Path) -> None:
    (tmp_path / "a.js").write_text(
        "const { fnB } = require('./b');\n"
        "function fnA(db, x) {\n"
        "  fnB(db, x);\n"
        "  return db.query('SELECT ' + x);\n"
        "}\n"
        "module.exports = { fnA };\n",
        encoding="utf-8",
    )
    (tmp_path / "b.js").write_text(
        "const { fnA } = require('./a');\n"
        "function fnB(db, y) {\n"
        "  return fnA(db, y);\n"
        "}\n"
        "module.exports = { fnB };\n",
        encoding="utf-8",
    )

    cyc = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="a.js",
        sink_line=4,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert cyc.has_taint_flow is False

    cap_dir = tmp_path / "cap"
    cap_dir.mkdir()
    (cap_dir / "dao.js").write_text(
        "export function run(db, k) { return db.query('SELECT ' + k); }\n",
        encoding="utf-8",
    )
    (cap_dir / "svc.js").write_text(
        "import { run } from './dao';\n"
        "export function middle(db, m) { return run(db, m); }\n",
        encoding="utf-8",
    )
    (cap_dir / "ctrl.js").write_text(
        "import { middle } from './svc';\n"
        "export function entry(req, db) { return middle(db, req.query.q); }\n",
        encoding="utf-8",
    )

    capped = trace_intraprocedural_sink_taint(
        cap_dir,
        file_path="dao.js",
        sink_line=1,
        sink_kind=SinkKind.SQL_QUERY,
        max_hop_depth=1,
    )
    assert capped.has_taint_flow is False
    assert capped.hop_budget_exhausted is True


def test_js_nested_return_helper_benign_samefile_caller_and_receiver_precision(
    tmp_path: Path,
) -> None:
    # 1. Nested non-recursive return-helper call: wrap(wrap(req.query.q))
    (tmp_path / "nested.js").write_text(
        "function wrap(s) { return '(' + s + ')'; }\n"
        "function handler(req, db) {\n"
        "  return db.query(wrap(wrap(req.query.q)));\n"
        "}\n",
        encoding="utf-8",
    )
    nested_res = trace_intraprocedural_sink_taint(
        tmp_path, file_path="nested.js", sink_line=3, sink_kind=SinkKind.SQL_QUERY
    )
    assert nested_res.has_taint_flow is True
    assert nested_res.resolved_sources[0].parameter_name == "q"

    # 2. Benign same-file call must NOT shadow cross-file tainted caller
    shadow_dir = tmp_path / "shadow"
    shadow_dir.mkdir()
    (shadow_dir / "dao.js").write_text(
        "function runSql(db, kw) { return db.query('SELECT ' + kw); }\n"
        "function health(db) { return runSql(db, 'ok'); }\n"
        "module.exports = { runSql };\n",
        encoding="utf-8",
    )
    (shadow_dir / "routes.js").write_text(
        "const { runSql } = require('./dao');\n"
        "function search(req, db) { return runSql(db, req.query.q); }\n",
        encoding="utf-8",
    )
    shadow_res = trace_intraprocedural_sink_taint(
        shadow_dir, file_path="dao.js", sink_line=1, sink_kind=SinkKind.SQL_QUERY
    )
    assert shadow_res.has_taint_flow is True
    assert shadow_res.resolved_sources[0].source_file == "routes.js"
    assert shadow_res.resolved_sources[0].parameter_name == "q"

    # 3. Importing a class must NOT match unrelated receiver calling same method name
    fp_dir = tmp_path / "fp_recv"
    fp_dir.mkdir()
    (fp_dir / "svc.js").write_text(
        "class SearchService {\n"
        "  handle(db, kw) { return db.query('SELECT ' + kw); }\n"
        "}\n"
        "module.exports = { SearchService };\n",
        encoding="utf-8",
    )
    (fp_dir / "ctrl.js").write_text(
        "const { SearchService } = require('./svc');\n"
        "function endpoint(req, db, unrelatedObj) {\n"
        "  return unrelatedObj.handle(db, req.query.q);\n"
        "}\n",
        encoding="utf-8",
    )
    fp_res = trace_intraprocedural_sink_taint(
        fp_dir, file_path="svc.js", sink_line=2, sink_kind=SinkKind.SQL_QUERY
    )
    assert fp_res.has_taint_flow is False
