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
