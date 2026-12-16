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
