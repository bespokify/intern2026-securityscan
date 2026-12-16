"""Static App & API misconfiguration auditor for Python and JS/TS repositories."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from websecuritycheck.analysis.opengrep_adapter import _IGNORED_DIRS
from websecuritycheck.policy.redaction import redact_text

from .models import MisconfigAuditRecord

_TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "fixtures", "mocks"})
_JS_SUFFIXES = frozenset({".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"})

_JS_STACKTRACE_RE = re.compile(
    r"""\b(?:res|response)\b[^;\n]*(?:\.send|\.json)\s*\([^;\n]*\berr(?:or)?\.stack\b"""
)
_JS_HARDCODED_JWT_RE = re.compile(
    r"""\bjwt\.(?:sign|verify)\s*\([^,\n]+,\s*['"`]([^'"`\n]{6,})['"`]"""
)
_JS_INSECURE_COOKIE_RE = re.compile(r"""\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b""")


def _is_test_file(rel: Path) -> bool:
    parts = [p.casefold() for p in rel.parts]
    if any(p in _TEST_DIR_NAMES for p in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return name.startswith("test_") or name.endswith(
        ("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts")
    )


def _audit_python_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=rel_posix)
    except SyntaxError:
        return findings, seq

    def _line_excerpt(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return redact_text(lines[lineno - 1].strip(), max_chars=240)
        return ""

    for node in ast.walk(tree):
        # 1. Django / app DEBUG = True
        if isinstance(node, ast.Assign):
            if (
                isinstance(node.value, ast.Constant)
                and node.value.value is True
                and any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in node.targets)
            ):
                seq += 1
                findings.append(
                    MisconfigAuditRecord(
                        audit_id=f"MIS-{seq:03d}",
                        category="DEBUG_MODE_ENABLED",
                        severity="HIGH",
                        source="STATIC_CONFIG",
                        title="Hardcoded DEBUG = True in Python configuration",
                        detail="Debug mode exposes interactive tracebacks and internal settings.",
                        target_or_file=rel_posix,
                        line=int(node.lineno),
                        evidence_excerpt=_line_excerpt(int(node.lineno)),
                        is_deploy_blocker=True,
                    )
                )

        # 2. Flask/FastAPI app.run(debug=True) & PyJWT verify_signature=False
        elif isinstance(node, ast.Call):
            fn_name = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else (node.func.id if isinstance(node.func, ast.Name) else "")
            )
            if fn_name == "run":
                for kw in node.keywords:
                    if (
                        kw.arg == "debug"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        seq += 1
                        findings.append(
                            MisconfigAuditRecord(
                                audit_id=f"MIS-{seq:03d}",
                                category="DEBUG_MODE_ENABLED",
                                severity="HIGH",
                                source="STATIC_CONFIG",
                                title="Application started with debug=True",
                                detail="Running with debug=True exposes debugger/stacktraces.",
                                target_or_file=rel_posix,
                                line=int(node.lineno),
                                evidence_excerpt=_line_excerpt(int(node.lineno)),
                                is_deploy_blocker=True,
                            )
                        )
            elif fn_name == "decode" and isinstance(node.func, ast.Attribute):
                obj_txt = ast.unparse(node.func.value) if hasattr(ast, "unparse") else ""
                if "jwt" in obj_txt.casefold():
                    for kw in node.keywords:
                        if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                            for k_node, v_node in zip(kw.value.keys, kw.value.values, strict=False):
                                if (
                                    isinstance(k_node, ast.Constant)
                                    and k_node.value == "verify_signature"
                                    and isinstance(v_node, ast.Constant)
                                    and v_node.value is False
                                ):
                                    seq += 1
                                    findings.append(
                                        MisconfigAuditRecord(
                                            audit_id=f"MIS-{seq:03d}",
                                            category="JWT_WEAK_CONFIG",
                                            severity="CRITICAL",
                                            source="STATIC_CONFIG",
                                            title="JWT signature verification explicitly disabled",
                                            detail="verify_signature=False accepts forged tokens.",
                                            target_or_file=rel_posix,
                                            line=int(node.lineno),
                                            evidence_excerpt=_line_excerpt(int(node.lineno)),
                                            is_deploy_blocker=True,
                                        )
                                    )

    return findings, seq


def _audit_js_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            continue
        if _JS_STACKTRACE_RE.search(line):
            seq += 1
            findings.append(
                MisconfigAuditRecord(
                    audit_id=f"MIS-{seq:03d}",
                    category="EXPRESS_STACKTRACE_LEAK",
                    severity="MEDIUM",
                    source="STATIC_CONFIG",
                    title="HTTP response exposes err.stack to clients",
                    detail="Returning stack traces leaks internal file paths and dependencies.",
                    target_or_file=rel_posix,
                    line=idx,
                    evidence_excerpt=redact_text(stripped, max_chars=240),
                    is_deploy_blocker=False,
                )
            )
        m_jwt = _JS_HARDCODED_JWT_RE.search(line)
        if m_jwt:
            raw_secret = m_jwt.group(1)
            safe_line = stripped.replace(raw_secret, "[REDACTED_JWT_SECRET]")
            seq += 1
            findings.append(
                MisconfigAuditRecord(
                    audit_id=f"MIS-{seq:03d}",
                    category="JWT_WEAK_CONFIG",
                    severity="HIGH",
                    source="STATIC_CONFIG",
                    title="Hardcoded string secret passed to jwt.sign/jwt.verify",
                    detail="Hardcoded JWT signing secret enables token forgery if code leaks.",
                    target_or_file=rel_posix,
                    line=idx,
                    evidence_excerpt=redact_text(safe_line, max_chars=240),
                    is_deploy_blocker=True,
                )
            )
        if _JS_INSECURE_COOKIE_RE.search(line) and (
            "httponly" in line.casefold()
            or "cookie" in line.casefold()
            or "session" in line.casefold()
        ):
            seq += 1
            findings.append(
                MisconfigAuditRecord(
                    audit_id=f"MIS-{seq:03d}",
                    category="INSECURE_SESSION_COOKIE",
                    severity="MEDIUM",
                    source="STATIC_CONFIG",
                    title="Session or auth cookie explicitly disables httpOnly/secure",
                    detail="Cookies without httpOnly/secure are exposed to XSS or MITM.",
                    target_or_file=rel_posix,
                    line=idx,
                    evidence_excerpt=redact_text(stripped, max_chars=240),
                    is_deploy_blocker=False,
                )
            )
    return findings, seq


def scan_repository_misconfigurations(repo_root: str | Path) -> tuple[MisconfigAuditRecord, ...]:
    """Run deterministic static App & API misconfiguration checks over a repository."""
    root = Path(repo_root).resolve()
    if not root.is_dir():
        return ()

    results: list[MisconfigAuditRecord] = []
    seq = 0
    for fpath in sorted(root.rglob("*")):
        if not fpath.is_file():
            continue
        try:
            rel = fpath.relative_to(root)
        except ValueError:
            continue
        if any(part in _IGNORED_DIRS for part in rel.parts) or _is_test_file(rel):
            continue
        suffix = fpath.suffix.lower()
        if suffix != ".py" and suffix not in _JS_SUFFIXES:
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel_posix = rel.as_posix()
        if suffix == ".py":
            found, seq = _audit_python_file(rel_posix, text, seq)
        else:
            found, seq = _audit_js_file(rel_posix, text, seq)
        results.extend(found)

    return tuple(results)


__all__ = ["scan_repository_misconfigurations"]
