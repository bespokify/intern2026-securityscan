"""Unit tests for RepoAstCache, TaintHopBudget, and TaintHopState."""

from __future__ import annotations

from pathlib import Path

from websecuritycheck.analysis.ast_taint.call_index import (
    DEFAULT_MAX_HOP_DEPTH,
    RepoAstCache,
    TaintHopBudget,
    TaintHopState,
)


def test_repo_ast_cache_parses_python_and_js_files_only_once(tmp_path: Path) -> None:
    (tmp_path / "helper.py").write_text("def run(x):\n    return x\n", encoding="utf-8")
    (tmp_path / "helper.ts").write_text(
        "export function run(x: string) { return x; }\n", encoding="utf-8"
    )

    cache = RepoAstCache(tmp_path)
    py1 = cache.get_python_module("helper.py")
    py2 = cache.get_python_module("helper.py")
    py3 = cache.get_python_module("./helper.py")
    assert py1 is not None and py1 is py2 and py1 is py3

    js1 = cache.get_js_ts_tree("helper.ts")
    js2 = cache.get_js_ts_tree("helper.ts")
    assert js1 is not None and js1 is js2
    assert cache.stats_parse_count() == 2

    py_files = cache.list_source_files("python")
    js_files = cache.list_source_files("js_ts")
    assert py_files == ("helper.py",)
    assert js_files == ("helper.ts",)


def test_repo_ast_cache_rejects_traversal_and_malformed_files_fail_closed(
    tmp_path: Path,
) -> None:
    (tmp_path / "outside.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=123\n", encoding="utf-8")

    cache = RepoAstCache(tmp_path)
    # Even when outside.py exists inside repo_root, ../outside.py and /outside.py must fail closed
    assert cache.get_python_module("../outside.py") is None
    assert cache.get_python_module("/outside.py") is None
    assert cache.get_python_module(".env") is None
    assert cache.get_python_module("broken.py") is None
    # Negative results are cached so malformed files aren't re-parsed repeatedly
    count_after_first = cache.stats_parse_count()
    assert cache.get_python_module("broken.py") is None
    assert cache.stats_parse_count() == count_after_first


def test_taint_hop_state_enforces_depth_and_total_hop_budget() -> None:
    assert DEFAULT_MAX_HOP_DEPTH == 4
    budget = TaintHopBudget(max_hop_depth=2, max_total_hops_visited=3)
    state = TaintHopState()

    assert state.try_consume_hop(1, budget) is True
    assert state.try_consume_hop(2, budget) is True
    assert state.max_depth_reached == 2
    assert state.budget_exhausted is False

    # Exceeds max_hop_depth (3 > 2)
    assert state.try_consume_hop(3, budget) is False
    assert state.budget_exhausted is True

    # Reset exhaustion check with fresh state hitting total budget
    state2 = TaintHopState()
    assert state2.try_consume_hop(1, budget) is True
    assert state2.try_consume_hop(1, budget) is True
    assert state2.try_consume_hop(1, budget) is True
    assert state2.try_consume_hop(1, budget) is False
    assert state2.budget_exhausted is True
