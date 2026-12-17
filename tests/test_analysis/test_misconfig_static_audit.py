"""Unit tests for Plan 2 Contract C (Static) — App & API Misconfiguration Audit."""

from __future__ import annotations

from pathlib import Path

from websecuritycheck.analysis.misconfig import (
    MisconfigAuditRecord,
    scan_repository_misconfigurations,
)


def test_static_misconfig_audit_detects_debug_stacktrace_jwt_and_cookie_issues(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "settings.py").write_text(
        "DEBUG = True\n"
        "def decode_tok(tok):\n"
        '    return jwt.decode(tok, options={"verify_signature": False})\n'
        "def run_srv(app):\n"
        "    app.run(debug=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "server.js").write_text(
        'const token = jwt.sign(payload, "my-hardcoded-jwt-secret-key");\n'
        "app.use((err, req, res, next) => {\n"
        "  res.status(500).json({ error: err.stack });\n"
        "});\n"
        "app.use(session({ cookie: { httpOnly: false, secure: false } }));\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    assert all(isinstance(r, MisconfigAuditRecord) for r in records)
    categories = {r.category for r in records}
    assert "DEBUG_MODE_ENABLED" in categories
    assert "JWT_WEAK_CONFIG" in categories
    assert "EXPRESS_STACKTRACE_LEAK" in categories
    assert "INSECURE_SESSION_COOKIE" in categories
    assert all(r.source == "STATIC_CONFIG" for r in records)


def test_static_misconfig_audit_suppresses_safe_code_and_test_files(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "safe.py").write_text(
        'DEBUG = os.getenv("DEBUG") == "true"\n'
        "DEBUG_FLAG = False\n"
        'jwt.decode(tok, key, algorithms=["HS256"])\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "safe.js").write_text(
        "const token = jwt.sign(payload, process.env.JWT_SECRET, { algorithm: 'HS256' });\n"
        "console.error(err.stack);\n"
        "const mailer = nodemailer.createTransport({ host: 'smtp.local', secure: false });\n"
        "app.use(session({ cookie: { httpOnly: true, secure: true } }));\n",
        encoding="utf-8",
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("DEBUG = True\n", encoding="utf-8")

    records = scan_repository_misconfigurations(tmp_path)
    assert records == ()


def test_static_misconfig_detects_python_env_debug_defaults_and_yaml_json_debug(
    tmp_path: Path,
) -> None:
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "env_settings.py").write_text(
        'import os\n'
        'DEBUG_A = os.getenv("DEBUG", "True")\n'
        'DEBUG_B = os.environ.get("DEBUG", "1")\n'
        'DEBUG_C = os.getenv("APP_DEBUG", "yes")\n'
        'SAFE_A = os.getenv("DEBUG", "false")\n'
        'SAFE_B = os.environ.get("DEBUG", "0")\n',
        encoding="utf-8",
    )
    (tmp_path / "config" / "app.yaml").write_text(
        "server:\n  port: 8080\n  debug: true\n# debug: true\n",
        encoding="utf-8",
    )
    (tmp_path / "config" / "runtime.json").write_text(
        '{"server": {"debug": true}}\n',
        encoding="utf-8",
    )
    (tmp_path / "config" / "app.example.yaml").write_text(
        "debug: true\n",
        encoding="utf-8",
    )
    (tmp_path / "config" / "sample.json").write_text(
        '{"debug": true}\n',
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    debug_recs = [r for r in records if r.category == "DEBUG_MODE_ENABLED"]
    files_and_lines = {(r.target_or_file, r.line) for r in debug_recs}
    assert ("config/env_settings.py", 2) in files_and_lines
    assert ("config/env_settings.py", 3) in files_and_lines
    assert ("config/env_settings.py", 4) in files_and_lines
    assert ("config/env_settings.py", 5) not in files_and_lines
    assert ("config/env_settings.py", 6) not in files_and_lines
    assert any(r.target_or_file == "config/app.yaml" for r in debug_recs)
    assert any(r.target_or_file == "config/runtime.json" for r in debug_recs)
    assert not any("example" in r.target_or_file for r in debug_recs)
    assert not any("sample" in r.target_or_file for r in debug_recs)


def test_static_misconfig_detects_pyjwt_weak_algorithms_and_js_fallback_secrets(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "auth.py").write_text(
        "import jwt\n"
        "def f1(t, k): return jwt.decode(t, k, algorithms=None)\n"
        'def f2(t, k): return jwt.decode(t, k, algorithms=["none"])\n'
        'def f3(t, k): return jwt.decode(t, k, algorithms=["RS256", "HS256"])\n'
        'def f4(t, k): return jwt.decode(t, k, algorithms=["RS256", "RS384"])\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "auth.ts").write_text(
        'const a = jwt.sign(payload, process.env.JWT_SECRET || "secret123");\n'
        'const b = jwt.verify(tok, process.env.JWT_SECRET ?? "dev-secret");\n'
        "const c = jwt.verify(tok, process.env.JWT_SECRET);\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    jwt_recs = [r for r in records if r.category == "JWT_WEAK_CONFIG"]
    py_lines = {r.line for r in jwt_recs if r.target_or_file == "src/auth.py"}
    ts_lines = {r.line for r in jwt_recs if r.target_or_file == "src/auth.ts"}

    assert py_lines == {2, 3, 4}
    assert ts_lines == {1, 2}
    # Ensure fallback secret literals are redacted in evidence_excerpt
    for r in jwt_recs:
        assert "secret123" not in r.evidence_excerpt
        assert "dev-secret" not in r.evidence_excerpt


def test_static_misconfig_cookie_context_avoids_smtp_redis_proxy_false_positives(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "infra.js").write_text(
        "const mailer = nodemailer.createTransport({\n"
        "  host: 'smtp.internal',\n"
        "  port: 587,\n"
        "  secure: false,\n"
        "});\n"
        "const proxy = createProxyMiddleware({\n"
        "  target: 'https://backend.local',\n"
        "  secure: false,\n"
        "});\n"
        "const redisClient = createClient({ socket: { secure: false } });\n"
        "const sessionProxy = createProxyMiddleware({ target: 'https://b', secure: false });\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "cookies.js").write_text(
        'res.cookie("sid", token, {\n'
        "  sameSite: 'lax',\n"
        "  secure: false,\n"
        "});\n"
        "app.use(cookieSession({ name: 's', secure: false }));\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    cookie_recs = [r for r in records if r.category == "INSECURE_SESSION_COOKIE"]
    assert not any(r.target_or_file == "src/infra.js" for r in cookie_recs)
    cookie_lines = {r.line for r in cookie_recs if r.target_or_file == "src/cookies.js"}
    assert 3 in cookie_lines
    assert 5 in cookie_lines


def test_stage2_review_important_1_js_jwt_multi_field_payload_and_safe_fallback(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "jwt_cases.js").write_text(
        # Safe: fallback is in 1st arg (payload), 2nd arg is env var -> MUST NOT fire
        'const safe = jwt.sign({ id: user.id, role: user.role || "guest" }, '
        "process.env.JWT_SECRET);\n"
        # Vulnerable: multi-field payload + hardcoded secret in 2nd arg
        'const vuln1 = jwt.sign({ id: u.id, role: u.role }, "hardcoded-jwt-secret");\n'
        # Vulnerable: multi-line + multi-field payload + fallback secret in 2nd arg
        "const vuln2 = jwt.sign(\n"
        "  { id: u.id, email: u.email, role: u.role },\n"
        '  process.env.JWT_SECRET || "secret123"\n'
        ");\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    jwt_recs = [r for r in records if r.category == "JWT_WEAK_CONFIG"]
    assert len(jwt_recs) == 2
    lines = {r.line for r in jwt_recs}
    assert 1 not in lines
    assert 2 in lines
    assert any(ln in {3, 5} for ln in lines)
    for r in jwt_recs:
        assert "hardcoded-jwt-secret" not in r.evidence_excerpt
        assert "secret123" not in r.evidence_excerpt


def test_stage2_review_important_2_js_cookie_paren_drift_and_block_comments(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "drift.js").write_text(
        'res.cookie("a", "b", { name: "app(", httpOnly: true, secure: true }); '
        "mailer.createTransport({\n"
        "  secure: false,\n"
        "});\n"
        "/*\n"
        "res.cookie('x', 'y', { secure: false });\n"
        "*/\n"
        'res.cookie("sid", tok, {\n'
        "  // dev :)\n"
        "  secure: false,\n"
        "});\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    cookie_recs = [r for r in records if r.category == "INSECURE_SESSION_COOKIE"]
    # Only line 9 (real res.cookie secure: false after // dev :)) should fire;
    # line 2 (nodemailer) and line 5 (block comment) must NOT fire!
    assert [r.line for r in cookie_recs] == [9]


def test_stage2_review_important_3_yaml_block_scalar_and_examples_dir_skipped(
    tmp_path: Path,
) -> None:
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "ci.yaml").write_text(
        "notes: |\n"
        "  debug: true\n"
        "server:\n"
        "  debug: false\n",
        encoding="utf-8",
    )
    (tmp_path / "config" / "quoted.yaml").write_text(
        'server:\n  "debug": true\n',
        encoding="utf-8",
    )
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "demo.yaml").write_text("debug: true\n", encoding="utf-8")
    (tmp_path / "pnpm-lock.yaml").write_text("debug: true\n", encoding="utf-8")

    records = scan_repository_misconfigurations(tmp_path)
    debug_files = [r.target_or_file for r in records if r.category == "DEBUG_MODE_ENABLED"]
    assert debug_files == ["config/quoted.yaml"]


def test_stage2_final_important_1_js_template_interpolation_not_hardcoded_jwt(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "tpl_jwt.js").write_text(
        "const a = jwt.sign(payload, `${process.env.JWT_SECRET}`);\n"
        "const b = jwt.verify(tok, key ?? `${env.SECRET}`);\n"
        "const c = jwt.sign(payload, `static-backtick-secret`);\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    jwt_recs = [r for r in records if r.category == "JWT_WEAK_CONFIG"]
    assert [r.line for r in jwt_recs] == [3]
    assert "static-backtick-secret" not in jwt_recs[0].evidence_excerpt


def test_stage2_final_important_2_js_regex_literal_and_string_literal_no_desync(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "regex_str.js").write_text(
        "const clean = s.replace(/'/g, \"\");\n"
        "/*\n"
        "res.cookie('x', 'y', { secure: false });\n"
        "*/\n"
        'const doc = "Example: jwt.sign(payload, \'hardcoded-secret\')";\n'
        "res.cookie('sid', val.replace(/'/g, ''), { secure: false });\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    jwt_recs = [r for r in records if r.category == "JWT_WEAK_CONFIG"]
    cookie_recs = [r for r in records if r.category == "INSECURE_SESSION_COOKIE"]
    assert jwt_recs == []
    assert [r.line for r in cookie_recs] == [6]


def test_stage2_final_important_3_cookie_excludes_driver_session_and_nested_redis_store(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "session_nested.js").write_text(
        'const dbSess = driver.session({ defaultAccessMode: "READ", secure: false });\n'
        "app.use(session({\n"
        "  secret: process.env.SESSION_SECRET,\n"
        "  store: new RedisStore({ client: createClient({ socket: { secure: false } }) }),\n"
        "  cookie: { httpOnly: true, secure: true },\n"
        "}));\n"
        "app.use(session({\n"
        "  secret: process.env.SESSION_SECRET,\n"
        "  cookie: { httpOnly: true, secure: false },\n"
        "}));\n",
        encoding="utf-8",
    )

    records = scan_repository_misconfigurations(tmp_path)
    cookie_recs = [r for r in records if r.category == "INSECURE_SESSION_COOKIE"]
    assert [r.line for r in cookie_recs] == [9]
