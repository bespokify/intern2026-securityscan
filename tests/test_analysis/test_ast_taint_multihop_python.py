"""Tests for bounded multi-hop inter-procedural and cross-file Python AST taint."""

from __future__ import annotations

from pathlib import Path

from websecuritycheck.analysis.ast_taint import (
    RepoAstCache,
    trace_intraprocedural_sink_taint,
)
from websecuritycheck.domain.analysis_models import SinkKind
from websecuritycheck.domain.enums import InputLocation


def test_python_3hop_cross_file_route_to_service_to_dao_to_sink(tmp_path: Path) -> None:
    (tmp_path / "user_dao.py").write_text(
        "def run_raw_sql(cursor, keyword):\n"
        '    return cursor.execute(f"SELECT * FROM users WHERE name = \'{keyword}\'")\n',
        encoding="utf-8",
    )
    (tmp_path / "user_service.py").write_text(
        "from user_dao import run_raw_sql\n\n"
        "def search_users(cursor, term):\n"
        "    cleaned = term.strip()\n"
        "    return run_raw_sql(cursor, cleaned)\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "from flask import request\n"
        "from user_service import search_users\n\n"
        "def list_users(cursor):\n"
        '    q = request.args.get("q")\n'
        "    return search_users(cursor, q)\n",
        encoding="utf-8",
    )

    cache = RepoAstCache(tmp_path)
    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="user_dao.py",
        sink_line=2,
        sink_kind=SinkKind.SQL_QUERY,
        ast_cache=cache,
    )

    assert res.has_taint_flow is True
    assert res.is_sanitized_or_parameterized is False
    assert res.hop_count == 2
    assert res.resolved_sources
    src = res.resolved_sources[0]
    assert src.source_file == "routes.py"
    assert src.parameter_name == "q"
    assert src.location == InputLocation.QUERY
    steps_joined = " | ".join(res.dataflow_steps)
    assert "routes.py" in steps_joined
    assert "user_service.py" in steps_joined
    assert "user_dao.py" in steps_joined


def test_python_3hop_cross_file_return_value_helpers(tmp_path: Path) -> None:
    (tmp_path / "str_helpers.py").write_text(
        "def wrap_like(val):\n"
        '    return f"%{val.strip()}%"\n',
        encoding="utf-8",
    )
    (tmp_path / "sql_helpers.py").write_text(
        "from str_helpers import wrap_like\n\n"
        "def build_query(term):\n"
        "    pat = wrap_like(term)\n"
        '    return f"SELECT * FROM items WHERE title LIKE \'{pat}\'"\n',
        encoding="utf-8",
    )
    (tmp_path / "views.py").write_text(
        "from flask import request\n"
        "from sql_helpers import build_query\n\n"
        "def search(cursor):\n"
        '    raw = request.args.get("q")\n'
        "    sql = build_query(raw)\n"
        "    return cursor.execute(sql)\n",
        encoding="utf-8",
    )

    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="views.py",
        sink_line=7,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert res.has_taint_flow is True
    assert res.hop_count >= 2
    assert res.resolved_sources[0].parameter_name == "q"
    assert res.resolved_sources[0].location == InputLocation.QUERY


def test_python_class_method_multihop_self_and_service(tmp_path: Path) -> None:
    (tmp_path / "service.py").write_text(
        "class SearchService:\n"
        "    def handle(self, cursor, raw):\n"
        "        return self._exec(cursor, raw)\n\n"
        "    def _exec(self, cursor, kw):\n"
        '        return cursor.execute(f"SELECT * FROM docs WHERE body = \'{kw}\'")\n',
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text(
        "from flask import request\n"
        "from service import SearchService\n\n"
        "def endpoint(cursor):\n"
        "    svc = SearchService()\n"
        '    term = request.args.get("term")\n'
        "    return svc.handle(cursor, term)\n",
        encoding="utf-8",
    )

    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="service.py",
        sink_line=6,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert res.has_taint_flow is True
    assert res.hop_count >= 2
    assert res.resolved_sources[0].source_file == "api.py"
    assert res.resolved_sources[0].parameter_name == "term"


def test_python_mid_chain_sanitizer_stops_multihop_taint_zero_fp(tmp_path: Path) -> None:
    (tmp_path / "dao.py").write_text(
        "def fetch_by_id(cursor, user_id):\n"
        '    return cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
        encoding="utf-8",
    )
    (tmp_path / "svc.py").write_text(
        "from dao import fetch_by_id\n\n"
        "def get_user(cursor, raw_id):\n"
        "    safe_id = int(raw_id)\n"
        "    return fetch_by_id(cursor, safe_id)\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "from flask import request\n"
        "from svc import get_user\n\n"
        "def profile(cursor):\n"
        '    uid = request.args.get("id")\n'
        "    return get_user(cursor, uid)\n",
        encoding="utf-8",
    )

    res = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="dao.py",
        sink_line=2,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert res.has_taint_flow is False
    assert res.is_sanitized_or_parameterized is True


def test_python_mutual_recursion_and_budget_cap_terminate_cleanly(tmp_path: Path) -> None:
    (tmp_path / "mod_a.py").write_text(
        "from mod_b import fn_b\n\n"
        "def fn_a(cursor, x):\n"
        "    fn_b(cursor, x)\n"
        '    return cursor.execute(f"SELECT {x}")\n',
        encoding="utf-8",
    )
    (tmp_path / "mod_b.py").write_text(
        "from mod_a import fn_a\n\n"
        "def fn_b(cursor, y):\n"
        "    return fn_a(cursor, y)\n",
        encoding="utf-8",
    )

    cyc = trace_intraprocedural_sink_taint(
        tmp_path,
        file_path="mod_a.py",
        sink_line=5,
        sink_kind=SinkKind.SQL_QUERY,
    )
    assert cyc.has_taint_flow is False

    # Depth cap test: 2-hop chain with max_hop_depth=1 must stop at depth 1
    cap_dir = tmp_path / "cap"
    cap_dir.mkdir()
    (cap_dir / "dao.py").write_text(
        "def run(cursor, k):\n"
        '    return cursor.execute(f"SELECT {k}")\n',
        encoding="utf-8",
    )
    (cap_dir / "svc.py").write_text(
        "from dao import run\n\n"
        "def middle(cursor, m):\n"
        "    return run(cursor, m)\n",
        encoding="utf-8",
    )
    (cap_dir / "ctrl.py").write_text(
        "from flask import request\n"
        "from svc import middle\n\n"
        "def entry(cursor):\n"
        '    return middle(cursor, request.args.get("q"))\n',
        encoding="utf-8",
    )

    capped = trace_intraprocedural_sink_taint(
        cap_dir,
        file_path="dao.py",
        sink_line=2,
        sink_kind=SinkKind.SQL_QUERY,
        max_hop_depth=1,
    )
    assert capped.has_taint_flow is False
    assert capped.hop_budget_exhausted is True


def test_python_nested_return_helper_benign_samefile_caller_and_receiver_precision(
    tmp_path: Path,
) -> None:
    # 1. Nested non-recursive return-helper call: wrap(wrap(q))
    (tmp_path / "nested.py").write_text(
        "from flask import request\n\n"
        "def wrap(s):\n"
        '    return f"({s})"\n\n'
        "def handler(cursor):\n"
        '    return cursor.execute(wrap(wrap(request.args.get("q"))))\n',
        encoding="utf-8",
    )
    nested_res = trace_intraprocedural_sink_taint(
        tmp_path, file_path="nested.py", sink_line=7, sink_kind=SinkKind.SQL_QUERY
    )
    assert nested_res.has_taint_flow is True
    assert nested_res.resolved_sources[0].parameter_name == "q"

    # 2. Benign same-file call must NOT shadow cross-file tainted caller
    shadow_dir = tmp_path / "shadow"
    shadow_dir.mkdir()
    (shadow_dir / "dao.py").write_text(
        "def run_sql(cursor, keyword):\n"
        '    return cursor.execute(f"SELECT * FROM u WHERE n = \'{keyword}\'")\n\n'
        "def healthcheck(cursor):\n"
        '    return run_sql(cursor, "ok")\n',
        encoding="utf-8",
    )
    (shadow_dir / "routes.py").write_text(
        "from flask import request\n"
        "from dao import run_sql\n\n"
        "def search(cursor):\n"
        '    return run_sql(cursor, request.args.get("q"))\n',
        encoding="utf-8",
    )
    shadow_res = trace_intraprocedural_sink_taint(
        shadow_dir, file_path="dao.py", sink_line=2, sink_kind=SinkKind.SQL_QUERY
    )
    assert shadow_res.has_taint_flow is True
    assert shadow_res.resolved_sources[0].source_file == "routes.py"
    assert shadow_res.resolved_sources[0].parameter_name == "q"

    # 3. Importing a class must NOT match unrelated receiver object calling same method name
    fp_dir = tmp_path / "fp_recv"
    fp_dir.mkdir()
    (fp_dir / "svc.py").write_text(
        "class SearchService:\n"
        "    def handle(self, cursor, kw):\n"
        '        return cursor.execute(f"SELECT {kw}")\n',
        encoding="utf-8",
    )
    (fp_dir / "ctrl.py").write_text(
        "from flask import request\n"
        "from svc import SearchService\n\n"
        "def endpoint(cursor, unrelated_obj):\n"
        '    return unrelated_obj.handle(cursor, request.args.get("q"))\n',
        encoding="utf-8",
    )
    fp_res = trace_intraprocedural_sink_taint(
        fp_dir, file_path="svc.py", sink_line=3, sink_kind=SinkKind.SQL_QUERY
    )
    assert fp_res.has_taint_flow is False
