"""Security regression tests for Task 2 repo confinement and Opengrep/snapshot hardening."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from mcp_servers.websec_tools.analysis import opengrep as mcp_opengrep
from mcp_servers.websec_tools.analysis import source as mcp_source
from mcp_servers.websec_tools.errors import ToolError
from test_analysis.fixtures import make_endpoint, make_shop_analysis_request_with_scope
from websecuritycheck.analysis.auth_guard.analyzer import analyze_auth_guard_surface
from websecuritycheck.analysis.misconfig.static_audit import scan_repository_misconfigurations
from websecuritycheck.analysis.opengrep_adapter.snapshot import (
    _find_git_root,
    resolve_source_snapshot,
)
from websecuritycheck.analysis.repo_fs import (
    is_symlink_or_junction,
    iter_repo_files,
    read_repo_text_safe,
    resolve_repo_file,
    safe_json_loads,
    safe_yaml_load,
)
from websecuritycheck.analysis.route_binding.binder import extract_route_bindings
from websecuritycheck.analysis.secrets.scanner import scan_repository_secrets
from websecuritycheck.analysis.sinks.extractor import (
    extract_sink_candidates,
    read_sink_code_window,
)
from websecuritycheck.domain.enums import TestingMode


def _init_git_repo(repo: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-m", "init", "-q"], cwd=repo, check=True)


def _try_symlink(target: Path, link_path: Path) -> bool:
    try:
        os.symlink(target, link_path)
        return True
    except (OSError, NotImplementedError):
        return False


def test_resolve_source_snapshot_rejects_traversal_and_abs_subpath_without_leaking(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside_secret_dir"
    outside.mkdir()
    outside_file = outside / "etc_passwd.txt"
    outside_file.write_text("root:x:0:0:root", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")

    for bad_subpath in ("../../etc", "../outside_secret_dir", str(outside.resolve()), "/etc"):
        info = resolve_source_snapshot(repo, subpath=bad_subpath)
        assert info.error is not None
        assert info.tree_sha256 is None
        assert info.source_revision is None
        assert "outside_secret_dir" not in info.error
        assert str(outside.resolve()) not in info.error


def test_resolve_source_snapshot_hardens_git_flags_env_and_ignores_node_modules_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outer = tmp_path / "outer_git"
    outer.mkdir()
    (outer / "outer.txt").write_text("outer\n", encoding="utf-8")
    _init_git_repo(outer)

    repo = outer / "subrepo"
    repo.mkdir()
    (repo / "index.js").write_text("console.log('hi');\n", encoding="utf-8")
    _init_git_repo(repo)

    # Create a nested dir without .git inside outer to verify _find_git_root stops at boundary.
    nested_no_git = outer / "nogit"
    nested_no_git.mkdir()
    assert _find_git_root(nested_no_git, stop_at=nested_no_git) is None
    assert resolve_source_snapshot(nested_no_git).source_revision is None
    assert resolve_source_snapshot(nested_no_git).git_head is None

    # A non-empty subdir without .git (e.g. monorepo service or unpacked source) must NOT climb
    # to parent .git, yet still receives a deterministic tree:<sha256> source_revision.
    nested_with_code = outer / "service_no_git"
    nested_with_code.mkdir()
    (nested_with_code / "app.js").write_text("const ok = true;\n", encoding="utf-8")
    snap_sub = resolve_source_snapshot(nested_with_code)
    assert snap_sub.error is None
    assert snap_sub.git_head is None
    assert snap_sub.tree_sha256 is not None
    assert snap_sub.source_revision == f"tree:{snap_sub.tree_sha256}"

    # Simulate a symlink inside node_modules/.bin (must be pruned before symlink rejection).
    nm_bin = repo / "node_modules" / ".bin"
    nm_bin.mkdir(parents=True)
    nm_link = nm_bin / "tool"
    nm_link.write_text("#!/bin/sh\n", encoding="utf-8")

    real_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self.name == "tool" and "node_modules" in self.parts:
            return True
        return real_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    captured_calls: list[tuple[list[str], dict[str, str] | None]] = []
    real_run = subprocess.run

    def spy_run(cmd: Any, *args: Any, **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        if isinstance(cmd, list) and cmd and cmd[0] == "git":
            captured_calls.append((list(cmd), kwargs.get("env")))
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-should-not-leak")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ant-test-should-not-leak")
    monkeypatch.setattr(subprocess, "run", spy_run)

    info = resolve_source_snapshot(repo)
    assert info.error is None
    assert info.source_revision is not None
    assert info.tree_sha256 is not None
    assert len(captured_calls) >= 1
    for cmd, env in captured_calls:
        assert not any("safe.directory" in part for part in cmd)
        assert "core.fsmonitor=false" in cmd
        assert "core.hooksPath=/dev/null" in cmd
        assert env is not None
        assert env.get("GIT_CONFIG_NOSYSTEM") == "1"
        assert "OPENAI_API_KEY" not in env
        assert "ANTHROPIC_API_KEY" not in env


def test_symlink_and_junction_files_skipped_across_all_static_scanners(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_secret = outside / "outside.py"
    outside_secret.write_text(
        'DEBUG = True\nAPI_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        '@app.route("/outside-secret", methods=["POST"])\n'
        "def outside_handler():\n"
        "    return 'x'\n",
        encoding="utf-8",
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "safe.py").write_text(
        '@app.route("/safe", methods=["GET"])\ndef safe_handler():\n    return "ok"\n',
        encoding="utf-8",
    )
    # Real .env inside repo MUST still be scanned by scan_repository_secrets.
    fake_aws = "AKIA" + "9X8W7V6U5T4S3R2Q"
    (repo / ".env").write_text(f"AWS_ACCESS_KEY_ID={fake_aws}\n", encoding="utf-8")

    # Prepare symlink target (real symlink when OS permits, otherwise monkeypatched is_symlink).
    link_file = repo / "linked_evil.py"
    created_real_symlink = _try_symlink(outside_secret, link_file)
    if not created_real_symlink:
        link_file.write_text(outside_secret.read_text(encoding="utf-8"), encoding="utf-8")
        real_is_symlink = Path.is_symlink

        def fake_is_symlink(self: Path) -> bool:
            if self.name == "linked_evil.py":
                return True
            return real_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    _init_git_repo(repo)

    # 1. repo_fs helpers
    discovered_names = {p.name for p in iter_repo_files(repo)}
    assert "safe.py" in discovered_names
    assert "linked_evil.py" not in discovered_names
    assert resolve_repo_file(repo, "linked_evil.py") is None
    assert read_repo_text_safe(repo, "linked_evil.py") is None

    # Simulated Windows NTFS junction check
    real_is_junction = getattr(Path, "is_junction", None)
    monkeypatch.setattr(
        Path,
        "is_junction",
        lambda self: self.name == "safe.py",
        raising=False,
    )
    assert is_symlink_or_junction(repo / "safe.py") is True
    assert resolve_repo_file(repo, "safe.py") is None
    if real_is_junction is not None:
        monkeypatch.setattr(Path, "is_junction", real_is_junction)
    else:
        monkeypatch.delattr(Path, "is_junction", raising=False)

    # 2. secrets scanner skips linked_evil.py, still scans .env inside repo
    sec_res = scan_repository_secrets(repo)
    assert not any(f.file_path == "linked_evil.py" for f in sec_res.findings)
    assert any(f.file_path == ".env" for f in sec_res.findings)

    # 3. misconfig scanner skips linked_evil.py
    mis_res = scan_repository_misconfigurations(repo)
    assert not any(r.target_or_file == "linked_evil.py" for r in mis_res)

    # 4. auth_guard analyzer skips linked_evil.py
    ag_res = analyze_auth_guard_surface(repo)
    assert not any(r.file_path == "linked_evil.py" for r in ag_res.records)
    assert any(r.path == "/safe" for r in ag_res.records)

    # 5. route_binding extractor skips linked_evil.py
    req = make_shop_analysis_request_with_scope(
        source_repo_path=str(repo.resolve()),
        source_repository_ref=str(repo.resolve()),
        testing_mode=TestingMode.GRAYBOX,
    )
    req.target_model.endpoints = [
        make_endpoint(path="/outside-secret", method="POST"),
        make_endpoint(path="/safe", method="GET"),
    ]
    # Note: if repo snapshot sees a real/simulated non-ignored symlink, snapshot fails closed;
    # either way no binding for linked_evil.py may be produced.
    rb_res = extract_route_bindings(req)
    assert not any("linked_evil.py" in str(art) for art in rb_res.route_binding_artifacts)

    # 6. read_sink_code_window skips linked_evil.py
    assert read_sink_code_window(str(repo), "linked_evil.py", 1, 2) is None
    assert read_sink_code_window(str(repo), "safe.py", 1, 2) is not None


def test_mcp_opengrep_inserts_double_dash_strips_secrets_caps_errors_and_drops_bad_trace_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    app_file = repo / "app.py"
    app_file.write_text("x = 1\n", encoding="utf-8")
    _init_git_repo(repo)

    ruleset = tmp_path / "rules.yml"
    ruleset.write_text("rules: []\n", encoding="utf-8")
    monkeypatch.setenv("WEBSEC_OPENGREP_RULESET", str(ruleset.resolve()))

    captured_argv: list[str] = []

    async def fake_runner(
        argv: list[str], cwd: Path, output_path: Path, stderr_path: Path
    ) -> int:
        captured_argv.extend(argv)
        output_path.write_text(
            '{"version":"1.0","results":[],"paths":{"scanned":["app.py"]},"errors":['
            + ",".join(f'{{"message":"err-{i}"}}' for i in range(150))
            + "]}",
            encoding="utf-8",
        )
        return 0

    result = asyncio.run(mcp_opengrep.analyze_source(str(repo), ".", runner=fake_runner))
    assert captured_argv[-2] == "--"
    assert captured_argv[-1] == "."
    assert len(result["data"]["errors"]) == 100

    # Verify _default_runner strips host secrets from child_env.
    captured_env: dict[str, str] = {}

    class _DummyProcess:
        returncode: int | None = 0

        async def wait(self) -> int:
            return 0

        def kill(self) -> None:
            self.returncode = -9

    async def spy_exec(*args: Any, **kwargs: Any) -> _DummyProcess:
        captured_env.update(kwargs.get("env") or {})
        return _DummyProcess()

    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-value")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ant-secret-value")
    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy_exec)
    out_p = tmp_path / "out.json"
    err_p = tmp_path / "err.log"
    asyncio.run(mcp_opengrep._default_runner(["opengrep"], repo, out_p, err_p))
    assert "OPENAI_API_KEY" not in captured_env
    assert "ANTHROPIC_API_KEY" not in captured_env

    # Verify _normalize_trace drops out-of-scope / symlinked path entries.
    trace = {
        "taint_source": [
            "CliLoc",
            [{"path": "../../etc/passwd", "start": {"line": 1, "col": 1}}, "src"],
        ],
        "taint_sink": [
            "CliLoc",
            [{"path": "app.py", "start": {"line": 1, "col": 1}}, "sink"],
        ],
    }
    norm = mcp_opengrep._normalize_trace(trace, repo.resolve(), repo.resolve(), repo.resolve())
    assert "path" not in norm["taint_source"][1][0]
    assert norm["taint_sink"][1][0]["path"] == "app.py"

    # Verify _resolve_reported_path rejects symlinked absolute path before resolve().
    real_is_symlink = Path.is_symlink

    def fake_abs_symlink(self: Path) -> bool:
        if self == app_file.resolve():
            return True
        return real_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_abs_symlink)
    with pytest.raises(ToolError) as exc_symlink:
        mcp_opengrep._resolve_reported_path(repo.resolve(), str(app_file.resolve()))
    assert exc_symlink.value.code == "E_PARSE"

    # Null-byte absolute path must raise ToolError("E_PARSE"), never uncaught ValueError.
    with pytest.raises(ToolError) as exc_null:
        mcp_opengrep._resolve_reported_path(repo.resolve(), f"{app_file.resolve()}\x00.py")
    assert exc_null.value.code == "E_PARSE"


def test_safe_yaml_and_json_defend_against_alias_bombs_and_deep_nesting(tmp_path: Path) -> None:
    alias_bomb = (
        'a: &a ["x", "x", "x", "x"]\n'
        "b: &b [*a, *a, *a, *a]\n"
        "c: &c [*b, *b, *b, *b]\n"
    )
    with pytest.raises(yaml.YAMLError):
        safe_yaml_load(alias_bomb)

    deep_json = "[" * 1500 + "1" + "]" * 1500
    # CPython 3.12's C _json parser may succeed at depth 1500; both safe_json_loads and
    # scan_repository_misconfigurations must survive without RecursionError (and return None
    # when RecursionError is triggered at extreme depth).
    _ = safe_json_loads(deep_json)
    extreme_json = "[" * 5000 + "1" + "]" * 5000
    assert safe_json_loads(extreme_json) is None

    deep_yaml = "[" * 1500 + "1" + "]" * 1500
    with pytest.raises(yaml.YAMLError):
        safe_yaml_load(deep_yaml)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "deep.json").write_text(deep_json, encoding="utf-8")
    (repo / "bomb.yml").write_text(alias_bomb, encoding="utf-8")
    (repo / "deep.yml").write_text(deep_yaml, encoding="utf-8")
    assert scan_repository_misconfigurations(repo) == ()


def test_sinks_extractor_fails_closed_on_invalid_scan_path_and_whitespace_abs_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    req = make_shop_analysis_request_with_scope(
        source_repo_path=str(repo.resolve()),
        source_repository_ref=str(repo.resolve()),
        testing_mode=TestingMode.GRAYBOX,
    )
    bad_scan = extract_sink_candidates(
        req,
        {"path": f"{repo.resolve()}/../outside", "findings": []},
    )
    assert any(
        "outside" in lim.lower() or "traversal" in lim.lower() for lim in bad_scan.limitations
    )

    rel_traversal_scan = extract_sink_candidates(
        req,
        {"path": "../outside", "findings": []},
    )
    assert any("traversal" in lim.lower() for lim in rel_traversal_scan.limitations)

    bad_finding = extract_sink_candidates(
        req,
        {
            "path": ".",
            "findings": [
                {
                    "rule_id": "test.sqli",
                    "file": " /etc/passwd",
                    "start_line": 1,
                }
            ],
        },
    )
    assert bad_finding.sink_candidates == []
    assert any("outside" in w.lower() or "unsafe" in w.lower() for w in bad_finding.warnings)

    # Empty approved_root must fail closed (PurePosixPath("") == PurePosixPath(".") must not match).
    from websecuritycheck.analysis.sinks import extractor as sinks_extractor

    empty_root_req = make_shop_analysis_request_with_scope(
        source_repo_path=str(repo.resolve()),
        source_repository_ref="/",
        testing_mode=TestingMode.GRAYBOX,
    )
    monkeypatch.setattr(
        sinks_extractor,
        "validate_source_analysis_scope",
        lambda _req, **_kw: (str(repo.resolve()), None),
    )
    empty_scan_res = extract_sink_candidates(
        empty_root_req,
        {"path": "/etc/passwd", "findings": []},
    )
    assert any("missing approved scope" in lim.lower() for lim in empty_scan_res.limitations)

    empty_file_res = extract_sink_candidates(
        empty_root_req,
        {
            "path": ".",
            "findings": [
                {
                    "rule_id": "test.sqli",
                    "file": "/etc/passwd",
                    "start_line": 1,
                }
            ],
        },
    )
    assert empty_file_res.sink_candidates == []
    assert any("missing approved repository root" in w.lower() for w in empty_file_res.warnings)


def test_mcp_source_stops_parent_walk_at_root_and_prunes_tree_depth(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outer_link = tmp_path / "link_parent"
    repo = outer_link / "repo"
    deep = repo / "a" / "b" / "c" / "d"
    deep.mkdir(parents=True)
    (repo / "top.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "a" / "mid.py").write_text("m = 1\n", encoding="utf-8")
    (deep / "leaf.py").write_text("y = 2\n", encoding="utf-8")

    # Even if an ancestor ABOVE root reports is_symlink() == True, _resolve_relative stops at root.
    real_is_symlink = Path.is_symlink

    def fake_parent_symlink(self: Path) -> bool:
        if self == outer_link.resolve():
            return True
        return real_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_parent_symlink)
    resolved = mcp_source._resolve_relative(repo.resolve(), "top.py", reject_symlink=True)
    assert resolved == (repo / "top.py").resolve()

    data, truncated = mcp_source._tree(repo.resolve(), ".", max_depth=1)
    assert truncated is True
    assert [f["path"] for f in data["files"]] == ["top.py"]


def test_source_files_named_password_or_secret_are_analyzed_while_secret_artifacts_stay_protected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from websecuritycheck.analysis.ast_taint.models import (
        _resolve_repo_file,
        extract_handler_code_slice,
    )
    from websecuritycheck.analysis.ast_taint.template_safety import (
        SAFE_ESCAPED_TEMPLATE_REASON,
        check_template_render_safety,
    )
    from websecuritycheck.analysis.route_binding.binder import _scan_repository_routes
    from websecuritycheck.analysis.sinks.trace_parser import sanitize_sink_text

    repo = tmp_path / "repo"
    (repo / "views").mkdir(parents=True)
    py_file = repo / "password_reset.py"
    py_file.write_text(
        'DEBUG = True\n'
        '@app.route("/reset-password", methods=["POST"])\n'
        "def reset_password():\n"
        '    api_key = "super-secret-value-123"\n'
        "    return api_key\n",
        encoding="utf-8",
    )
    ts_file = repo / "changePassword.ts"
    ts_file.write_text(
        "app.post('/change-password', (req, res) => {\n"
        "  res.render('change_password', { msg: req.body.msg });\n"
        "});\n",
        encoding="utf-8",
    )
    (repo / "views" / "change_password.ejs").write_text("<p><%= msg %></p>\n", encoding="utf-8")
    (repo / ".env").write_text("TOKEN=topsecret\n", encoding="utf-8")

    # auth_guard analyzes password_reset.py and changePassword.ts
    ag_res = analyze_auth_guard_surface(repo)
    ag_files = {r.file_path for r in ag_res.records}
    assert "password_reset.py" in ag_files
    assert "changePassword.ts" in ag_files

    # route_binding analyzes password_reset.py and changePassword.ts
    routes, _lims, _warns = _scan_repository_routes(repo.resolve())
    route_files = {r.file_path for r in routes}
    assert "password_reset.py" in route_files
    assert "changePassword.ts" in route_files

    # misconfig static_audit analyzes password_reset.py
    mis_res = scan_repository_misconfigurations(repo)
    assert any(r.target_or_file == "password_reset.py" for r in mis_res)

    # ast_taint _resolve_repo_file and extract_handler_code_slice allow source files
    # named *password* while rejecting secret artifacts (.env) and junctions/root symlinks.
    assert _resolve_repo_file(repo, "password_reset.py") == py_file.resolve()
    assert _resolve_repo_file(repo, "changePassword.ts") == ts_file.resolve()
    assert _resolve_repo_file(repo, ".env") is None
    assert extract_handler_code_slice(repo, "password_reset.py", 1, 5) is not None

    # template_safety analyzes changePassword.ts and views/change_password.ejs
    assert check_template_render_safety(repo, "changePassword.ts", 2) == (
        True,
        SAFE_ESCAPED_TEMPLATE_REASON,
    )

    # read_sink_code_window & sanitize_sink_text allow password_reset.py with value redaction
    # while still suppressing .env completely.
    window = read_sink_code_window(str(repo), "password_reset.py", 4, 4, before=1)
    assert window is not None
    assert "super-secret-value-123" not in window
    assert "<redacted>" in window
    assert read_sink_code_window(str(repo), ".env", 1, 1) is None

    clean_pw, redacted_pw = sanitize_sink_text('password = "mysecretval"', "password_reset.py")
    assert redacted_pw is True
    assert clean_pw is not None and "mysecretval" not in clean_pw
    assert sanitize_sink_text("TOKEN=topsecret", ".env") == (None, True)
    assert sanitize_sink_text("PRIVATE", "id_rsa") == (None, True)
    assert sanitize_sink_text("KEY", "vault.kdbx") == (None, True)

    # Windows junction & root symlink checks inherited by ast_taint._resolve_repo_file
    real_is_junction = getattr(Path, "is_junction", None)
    monkeypatch.setattr(
        Path,
        "is_junction",
        lambda self: self.name == "password_reset.py",
        raising=False,
    )
    assert _resolve_repo_file(repo, "password_reset.py") is None
    if real_is_junction is not None:
        monkeypatch.setattr(Path, "is_junction", real_is_junction)
    else:
        monkeypatch.delattr(Path, "is_junction", raising=False)

    real_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: self == repo or real_is_symlink(self),
    )
    assert _resolve_repo_file(repo, "password_reset.py") is None
