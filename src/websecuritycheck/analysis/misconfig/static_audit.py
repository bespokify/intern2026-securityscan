"""Static App & API misconfiguration auditor for Python, JS/TS, and YAML/JSON configs."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

import yaml

from websecuritycheck.analysis.opengrep_adapter import _IGNORED_DIRS
from websecuritycheck.policy.redaction import redact_text

from .models import MisconfigAuditRecord

_MAX_FILE_BYTES = 512_000
_TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "fixtures", "mocks"})
_EXAMPLE_DIR_NAMES = frozenset({"examples", "example", "samples", "sample", "templates"})
_JS_SUFFIXES = frozenset({".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"})
_YAML_SUFFIXES = frozenset({".yml", ".yaml"})
_SKIPPED_CONFIG_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "jsconfig.json",
        "composer.json",
        "composer.lock",
        "pnpm-lock.yaml",
        "pnpm-lock.json",
        "yarn.lock",
    }
)
_TRUTHY_ENV_STRINGS = frozenset({"1", "true", "yes", "on"})
_SYMMETRIC_JWT_ALGOS = frozenset({"HS256", "HS384", "HS512"})
_ASYMMETRIC_JWT_PREFIXES = ("RS", "PS", "ES", "ED")

_JS_STACKTRACE_RE = re.compile(
    r"""\b(?:res|response)\b[^;\n]*(?:\.send|\.json)\s*\([^;\n]*\berr(?:or)?\.stack\b"""
)
_JS_JWT_CALL_RE = re.compile(r"""\bjwt\.(?:sign|verify)\s*\(""")
_JS_PURE_STRING_RE = re.compile(r"""^\s*(['"`])([^'"`\n]{6,})\1\s*$""")
_JS_FALLBACK_LITERAL_RE = re.compile(r"""(?:\|\||\?\?)\s*(['"`])([^'"`\n]{4,})\1\s*$""")
_JS_INSECURE_COOKIE_RE = re.compile(r"""\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b""")
_JS_COOKIE_CALL_RE = re.compile(
    r"""(?:\b(?:res|response)\.cookie|\b(?:set_cookie|setCookie|cookieSession|expressSession|session))\s*\("""
)
_YAML_DEBUG_LINE_RE = re.compile(
    r"""^\s*(?:-\s*)?["']?debug["']?\s*:\s*true(?:\s|$)""", re.IGNORECASE
)
_JSON_DEBUG_LINE_RE = re.compile(r"""["']debug["']\s*:\s*true\b""", re.IGNORECASE)


def _is_test_file(rel: Path) -> bool:
    parts = [p.casefold() for p in rel.parts]
    if any(p in _TEST_DIR_NAMES for p in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return name.startswith("test_") or name.endswith(
        ("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts")
    )


def _is_example_or_sample_config(rel: Path) -> bool:
    parts = [p.casefold() for p in rel.parts]
    if any(p in _EXAMPLE_DIR_NAMES for p in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    if name in _SKIPPED_CONFIG_NAMES or (name.startswith("tsconfig.") and name.endswith(".json")):
        return True
    return (
        ".example" in name
        or ".sample" in name
        or ".template" in name
        or name.startswith(("example", "sample"))
    )


def _is_truthy_env_default(node: ast.AST) -> bool:
    if not isinstance(node, ast.Constant):
        return False
    if node.value is True or node.value == 1:
        return True
    if isinstance(node.value, str):
        return node.value.strip().casefold() in _TRUTHY_ENV_STRINGS
    return False


def _extract_jwt_algorithm_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value.strip().upper()]
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        names: list[str] = []
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                names.append(elt.value.strip().upper())
        return names
    return []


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

        elif isinstance(node, ast.Call):
            fn_name = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else (node.func.id if isinstance(node.func, ast.Name) else "")
            )
            obj_txt = (
                ast.unparse(node.func.value)
                if isinstance(node.func, ast.Attribute) and hasattr(ast, "unparse")
                else ""
            )

            # 2a. os.getenv("DEBUG", "True") / os.environ.get("DEBUG", "1")
            is_env_lookup = (fn_name == "getenv" and obj_txt in {"os", ""}) or (
                fn_name == "get" and obj_txt in {"os.environ", "environ"}
            )
            if (
                is_env_lookup
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                env_key = node.args[0].value.strip().upper()
                if env_key == "DEBUG" or env_key.endswith("_DEBUG"):
                    default_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                    if default_node is None:
                        for kw in node.keywords:
                            if kw.arg == "default":
                                default_node = kw.value
                                break
                    if default_node is not None and _is_truthy_env_default(default_node):
                        seq += 1
                        findings.append(
                            MisconfigAuditRecord(
                                audit_id=f"MIS-{seq:03d}",
                                category="DEBUG_MODE_ENABLED",
                                severity="MEDIUM",
                                source="STATIC_CONFIG",
                                title=f"Environment flag {env_key} defaults to truthy debug",
                                detail=(
                                    "Defaulting DEBUG env vars to a truthy value enables "
                                    "debug mode when the variable is unset in production."
                                ),
                                target_or_file=rel_posix,
                                line=int(node.lineno),
                                evidence_excerpt=_line_excerpt(int(node.lineno)),
                                is_deploy_blocker=False,
                            )
                        )

            # 2b. Flask/FastAPI app.run(debug=True)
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

            # 2c. PyJWT jwt.decode(...) weak options / algorithms
            elif (
                fn_name == "decode"
                and isinstance(node.func, ast.Attribute)
                and "jwt" in obj_txt.casefold()
            ):
                for kw in node.keywords:
                        if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                            for k_node, v_node in zip(
                                kw.value.keys, kw.value.values, strict=False
                            ):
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
                        elif kw.arg == "algorithms":
                            if isinstance(kw.value, ast.Constant) and kw.value.value is None:
                                seq += 1
                                findings.append(
                                    MisconfigAuditRecord(
                                        audit_id=f"MIS-{seq:03d}",
                                        category="JWT_WEAK_CONFIG",
                                        severity="CRITICAL",
                                        source="STATIC_CONFIG",
                                        title="JWT decode called with algorithms=None",
                                        detail=(
                                            "Omitting an algorithm allowlist enables algorithm "
                                            "confusion or signature bypass attacks."
                                        ),
                                        target_or_file=rel_posix,
                                        line=int(node.lineno),
                                        evidence_excerpt=_line_excerpt(int(node.lineno)),
                                        is_deploy_blocker=True,
                                    )
                                )
                            else:
                                algos = _extract_jwt_algorithm_names(kw.value)
                                has_none = "NONE" in algos
                                has_sym = any(a in _SYMMETRIC_JWT_ALGOS for a in algos)
                                has_asym = any(
                                    a.startswith(_ASYMMETRIC_JWT_PREFIXES) for a in algos
                                )
                                if has_none:
                                    seq += 1
                                    findings.append(
                                        MisconfigAuditRecord(
                                            audit_id=f"MIS-{seq:03d}",
                                            category="JWT_WEAK_CONFIG",
                                            severity="CRITICAL",
                                            source="STATIC_CONFIG",
                                            title="JWT decode allows insecure 'none' algorithm",
                                            detail="Allowing 'none' accepts unsigned JWT tokens.",
                                            target_or_file=rel_posix,
                                            line=int(node.lineno),
                                            evidence_excerpt=_line_excerpt(int(node.lineno)),
                                            is_deploy_blocker=True,
                                        )
                                    )
                                elif has_sym and has_asym:
                                    seq += 1
                                    findings.append(
                                        MisconfigAuditRecord(
                                            audit_id=f"MIS-{seq:03d}",
                                            category="JWT_WEAK_CONFIG",
                                            severity="HIGH",
                                            source="STATIC_CONFIG",
                                            title=(
                                                "JWT decode mixes asymmetric and symmetric "
                                                "algorithms"
                                            ),
                                            detail=(
                                                "Mixing RS*/ES* with HS* algorithms enables "
                                                "HMAC key confusion attacks."
                                            ),
                                            target_or_file=rel_posix,
                                            line=int(node.lineno),
                                            evidence_excerpt=_line_excerpt(int(node.lineno)),
                                            is_deploy_blocker=True,
                                        )
                                    )

    return findings, seq


def _strip_js_comments_preserve_newlines(text: str) -> str:
    """Replace JS/TS // and /* */ comments with spaces while preserving strings and newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _iter_js_calls(
    cleaned_text: str, call_re: re.Pattern[str]
) -> list[tuple[int, int, list[tuple[str, int]]]]:
    """Find balanced JS/TS call spans and top-level arguments with their start offsets."""
    calls: list[tuple[int, int, list[tuple[str, int]]]] = []
    n = len(cleaned_text)
    for match in call_re.finditer(cleaned_text):
        open_paren = match.end() - 1
        i = open_paren + 1
        paren_depth = 1
        brace_depth = 0
        bracket_depth = 0
        in_quote: str | None = None
        arg_start = i
        args: list[tuple[str, int]] = []
        close_paren = -1

        while i < n:
            ch = cleaned_text[i]
            if in_quote is not None:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
                i += 1
                continue
            if ch in {"'", '"', "`"}:
                in_quote = ch
            elif ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
                if paren_depth == 0:
                    args.append((cleaned_text[arg_start:i], arg_start))
                    close_paren = i
                    break
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "," and paren_depth == 1 and brace_depth == 0 and bracket_depth == 0:
                args.append((cleaned_text[arg_start:i], arg_start))
                arg_start = i + 1
            i += 1

        if close_paren != -1:
            calls.append((open_paren, close_paren, args))
    return calls


def _audit_js_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    cleaned = _strip_js_comments_preserve_newlines(text)
    raw_lines = text.splitlines()

    def _raw_line(lineno: int) -> str:
        if 1 <= lineno <= len(raw_lines):
            return raw_lines[lineno - 1].strip()
        return ""

    # 1. Stacktrace leak (line-based on comment-stripped text)
    for idx, line in enumerate(cleaned.splitlines(), start=1):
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
                    evidence_excerpt=redact_text(_raw_line(idx), max_chars=240),
                    is_deploy_blocker=False,
                )
            )

    # 2. JWT hardcoded / fallback secret in actual 2nd argument of jwt.sign/jwt.verify
    for _open_pos, _close_pos, args in _iter_js_calls(cleaned, _JS_JWT_CALL_RE):
        if len(args) < 2:
            continue
        secret_arg, secret_offset = args[1]
        m_pure = _JS_PURE_STRING_RE.match(secret_arg)
        m_fb = _JS_FALLBACK_LITERAL_RE.search(secret_arg) if not m_pure else None
        if m_pure or m_fb:
            match = m_pure or m_fb
            assert match is not None
            raw_secret = match.group(2)
            # Point line number to the non-whitespace start of the 2nd argument
            ws_lead = len(secret_arg) - len(secret_arg.lstrip())
            line_no = cleaned.count("\n", 0, secret_offset + ws_lead) + 1
            safe_line = _raw_line(line_no).replace(raw_secret, "[REDACTED_JWT_SECRET]")
            seq += 1
            findings.append(
                MisconfigAuditRecord(
                    audit_id=f"MIS-{seq:03d}",
                    category="JWT_WEAK_CONFIG",
                    severity="HIGH",
                    source="STATIC_CONFIG",
                    title=(
                        "Hardcoded string secret passed to jwt.sign/jwt.verify"
                        if m_pure
                        else "Hardcoded fallback secret passed to jwt.sign/jwt.verify"
                    ),
                    detail="Hardcoded JWT signing secret enables token forgery if code leaks.",
                    target_or_file=rel_posix,
                    line=line_no,
                    evidence_excerpt=redact_text(safe_line, max_chars=240),
                    is_deploy_blocker=True,
                )
            )

    # 3. Insecure session/cookie options strictly inside balanced cookie/session call spans
    seen_cookie_lines: set[int] = set()
    for open_pos, close_pos, _args in _iter_js_calls(cleaned, _JS_COOKIE_CALL_RE):
        call_slice = cleaned[open_pos : close_pos + 1]
        for m_opt in _JS_INSECURE_COOKIE_RE.finditer(call_slice):
            line_no = cleaned.count("\n", 0, open_pos + m_opt.start()) + 1
            if line_no in seen_cookie_lines:
                continue
            seen_cookie_lines.add(line_no)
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
                    line=line_no,
                    evidence_excerpt=redact_text(_raw_line(line_no), max_chars=240),
                    is_deploy_blocker=False,
                )
            )

    return findings, seq


def _mapping_has_debug_true(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.casefold() in {
                "scripts",
                "dependencies",
                "devdependencies",
            }:
                continue
            if isinstance(k, str) and k.casefold() == "debug" and v is True:
                return True
            if _mapping_has_debug_true(v):
                return True
    elif isinstance(obj, list):
        return any(_mapping_has_debug_true(item) for item in obj)
    return False


def _audit_yaml_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    try:
        parsed = yaml.safe_load(text)
    except yaml.YAMLError:
        return findings, seq
    if not _mapping_has_debug_true(parsed):
        return findings, seq

    line_no = 1
    excerpt = "debug: true"
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _YAML_DEBUG_LINE_RE.match(line):
            line_no = idx
            excerpt = stripped
            break

    seq += 1
    findings.append(
        MisconfigAuditRecord(
            audit_id=f"MIS-{seq:03d}",
            category="DEBUG_MODE_ENABLED",
            severity="MEDIUM",
            source="STATIC_CONFIG",
            title="YAML configuration enables debug: true",
            detail="Debug mode enabled in configuration exposes internal diagnostics.",
            target_or_file=rel_posix,
            line=line_no,
            evidence_excerpt=redact_text(excerpt, max_chars=240),
            is_deploy_blocker=False,
        )
    )
    return findings, seq


def _audit_json_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return findings, seq
    if not _mapping_has_debug_true(parsed):
        return findings, seq

    line_no = 1
    excerpt = '{"debug": true}'
    for idx, line in enumerate(text.splitlines(), start=1):
        if _JSON_DEBUG_LINE_RE.search(line):
            line_no = idx
            excerpt = line.strip()
            break

    seq += 1
    findings.append(
        MisconfigAuditRecord(
            audit_id=f"MIS-{seq:03d}",
            category="DEBUG_MODE_ENABLED",
            severity="MEDIUM",
            source="STATIC_CONFIG",
            title="JSON configuration enables debug: true",
            detail="Debug mode enabled in configuration exposes internal diagnostics.",
            target_or_file=rel_posix,
            line=line_no,
            evidence_excerpt=redact_text(excerpt, max_chars=240),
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
        is_code = suffix == ".py" or suffix in _JS_SUFFIXES
        is_yaml = suffix in _YAML_SUFFIXES
        is_json = suffix == ".json"
        if not (is_code or is_yaml or is_json):
            continue
        if (is_yaml or is_json) and _is_example_or_sample_config(rel):
            continue
        try:
            if fpath.stat().st_size > _MAX_FILE_BYTES:
                continue
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        rel_posix = rel.as_posix()
        if suffix == ".py":
            found, seq = _audit_python_file(rel_posix, text, seq)
        elif suffix in _JS_SUFFIXES:
            found, seq = _audit_js_file(rel_posix, text, seq)
        elif is_yaml:
            found, seq = _audit_yaml_file(rel_posix, text, seq)
        else:
            found, seq = _audit_json_file(rel_posix, text, seq)
        results.extend(found)

    return tuple(results)


__all__ = ["scan_repository_misconfigurations"]
