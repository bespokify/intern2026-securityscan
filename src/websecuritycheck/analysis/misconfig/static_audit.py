"""Static App & API misconfiguration auditor for Python, JS/TS, and YAML/JSON configs."""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

import yaml

from websecuritycheck.analysis.ast_taint.js_ts_ast_utils import (
    _js_lines,
    _js_parse,
    _js_text,
    _js_unwrap_parens,
)
from websecuritycheck.analysis.repo_fs import (
    IGNORED_DIRS,
    is_symlink_or_junction,
    iter_repo_files,
    read_repo_text_safe,
    safe_json_loads,
    safe_yaml_load,
)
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

_YAML_DEBUG_LINE_RE = re.compile(
    r"""^\s*(?:-\s*)?["']?debug["']?\s*:\s*true(?:\s|$)""", re.IGNORECASE
)
_JSON_DEBUG_LINE_RE = re.compile(r"""["']debug["']\s*:\s*true\b""", re.IGNORECASE)
_TS_SUFFIXES = frozenset({".ts", ".tsx"})
_COOKIE_BARE_CALLS = frozenset(
    {"session", "cookieSession", "expressSession", "set_cookie", "setCookie"}
)
_COOKIE_METHOD_CALLS = frozenset({"set_cookie", "setCookie"})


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


def _walk_ts_nodes(root: Any) -> list[Any]:
    nodes: list[Any] = []
    stack = [root]
    while stack:
        curr = stack.pop()
        nodes.append(curr)
        stack.extend(reversed(curr.named_children))
    return nodes


def _js_static_string_value(node: Any, content_bytes: bytes) -> str | None:
    """Return string content if node is a pure static string/template literal (no ${...})."""
    unwrapped = _js_unwrap_parens(node)
    if unwrapped is None:
        return None
    if unwrapped.type == "string":
        raw = _js_text(unwrapped, content_bytes)
        if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
            return raw[1:-1]
        return None
    if unwrapped.type == "template_string":
        if any(ch.type == "template_substitution" for ch in unwrapped.named_children):
            return None
        raw = _js_text(unwrapped, content_bytes)
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
            return raw[1:-1]
    return None


def _js_root_identifier(node: Any, content_bytes: bytes) -> str:
    curr = _js_unwrap_parens(node)
    while curr is not None:
        if curr.type == "identifier":
            return _js_text(curr, content_bytes)
        if curr.type == "member_expression":
            curr = curr.child_by_field_name("object")
        elif curr.type == "call_expression":
            curr = curr.child_by_field_name("function")
        else:
            break
    return ""


def _js_has_err_stack_expr(node: Any, content_bytes: bytes) -> bool:
    for sub in _walk_ts_nodes(node):
        if sub.type == "member_expression":
            obj = sub.child_by_field_name("object")
            prop = sub.child_by_field_name("property")
            if (
                obj is not None
                and prop is not None
                and _js_text(prop, content_bytes) == "stack"
                and _js_text(obj, content_bytes) in {"err", "error"}
            ):
                return True
    return False


def _js_pair_key_name(pair: Any, content_bytes: bytes) -> str:
    key = pair.child_by_field_name("key")
    if key is None:
        return ""
    raw = _js_text(key, content_bytes).strip()
    if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
        return raw[1:-1]
    return raw


def _js_find_insecure_cookie_pairs(obj_node: Any, content_bytes: bytes) -> list[Any]:
    """Find httpOnly: false / secure: false in cookie/session options (not nested calls)."""
    bad_pairs: list[Any] = []
    if obj_node is None or obj_node.type != "object":
        return bad_pairs
    for child in obj_node.named_children:
        if child.type != "pair":
            continue
        key_name = _js_pair_key_name(child, content_bytes)
        val = _js_unwrap_parens(child.child_by_field_name("value"))
        if val is None:
            continue
        if key_name in {"httpOnly", "secure"} and val.type == "false":
            bad_pairs.append(child)
        elif key_name == "cookie" and val.type == "object":
            bad_pairs.extend(_js_find_insecure_cookie_pairs(val, content_bytes))
    return bad_pairs


def _redact_js_secret_line(
    raw_lines_bytes: list[bytes],
    line_no: int,
    secret_node: Any,
    raw_secret: str,
) -> str:
    row = line_no - 1
    if not (0 <= row < len(raw_lines_bytes)):
        return "[REDACTED_JWT_SECRET]"
    line_bytes = raw_lines_bytes[row]
    start_point = getattr(secret_node, "start_point", None)
    end_point = getattr(secret_node, "end_point", None)
    if (
        isinstance(start_point, tuple)
        and isinstance(end_point, tuple)
        and start_point[0] == row
    ):
        start_col = start_point[1]
        if end_point[0] == row and end_point[1] >= start_col + 2:
            end_col = end_point[1]
            quote_open = line_bytes[start_col : start_col + 1]
            quote_close = line_bytes[end_col - 1 : end_col]
            if quote_open in {b"'", b'"', b"`"} and quote_close == quote_open:
                redacted_bytes = (
                    line_bytes[: start_col + 1]
                    + b"[REDACTED_JWT_SECRET]"
                    + line_bytes[end_col - 1 :]
                )
            else:
                redacted_bytes = (
                    line_bytes[:start_col] + b"[REDACTED_JWT_SECRET]" + line_bytes[end_col:]
                )
        else:
            quote_open = line_bytes[start_col : start_col + 1]
            if quote_open == b"`":
                redacted_bytes = line_bytes[: start_col + 1] + b"[REDACTED_JWT_SECRET]`"
            else:
                redacted_bytes = line_bytes[:start_col] + b"[REDACTED_JWT_SECRET]"
        result = redacted_bytes.decode("utf-8", errors="replace").strip()
    else:
        result = line_bytes.decode("utf-8", errors="replace").strip()
        result = result.replace(raw_secret, "[REDACTED_JWT_SECRET]")

    for part in sorted({p for p in raw_secret.splitlines() if p}, key=len, reverse=True):
        if part in result:
            result = result.replace(part, "[REDACTED_JWT_SECRET]")
    return result


def _audit_js_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    content_bytes = text.encode("utf-8", errors="replace")
    is_ts = Path(rel_posix).suffix.lower() in _TS_SUFFIXES
    tree = _js_parse(content_bytes, is_ts=is_ts)
    if tree is None:
        return findings, seq

    raw_lines = text.splitlines()
    raw_lines_bytes = content_bytes.splitlines()

    def _raw_line(lineno: int) -> str:
        if 1 <= lineno <= len(raw_lines):
            return raw_lines[lineno - 1].strip()
        return ""

    seen_cookie_lines: set[int] = set()
    for node in _walk_ts_nodes(tree.root_node):
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if fn is None or args_node is None:
            continue
        call_args = [c for c in args_node.named_children if c.type != "comment"]

        # 1. Express res.send/res.json(..., err.stack)
        if fn.type == "member_expression":
            obj = fn.child_by_field_name("object")
            prop = fn.child_by_field_name("property")
            prop_name = _js_text(prop, content_bytes) if prop is not None else ""
            obj_name = _js_text(obj, content_bytes) if obj is not None else ""
            root_id = _js_root_identifier(obj, content_bytes) if obj is not None else ""

            if (
                prop_name in {"send", "json"}
                and root_id in {"res", "response"}
                and any(_js_has_err_stack_expr(a, content_bytes) for a in call_args)
            ):
                line_no = _js_lines(node, content_bytes)[0]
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
                        line=line_no,
                        evidence_excerpt=redact_text(_raw_line(line_no), max_chars=240),
                        is_deploy_blocker=False,
                    )
                )

            # 2. jwt.sign / jwt.verify hardcoded or fallback secret in 2nd argument
            if (
                prop_name in {"sign", "verify"}
                and obj_name.casefold().endswith("jwt")
                and len(call_args) >= 2
            ):
                arg2 = _js_unwrap_parens(call_args[1])
                raw_secret: str | None = None
                secret_node: Any = arg2
                is_fallback = False

                pure_val = _js_static_string_value(arg2, content_bytes)
                if pure_val is not None and len(pure_val) >= 6:
                    raw_secret = pure_val
                elif arg2 is not None and arg2.type == "binary_expression":
                    op = arg2.child_by_field_name("operator")
                    right = arg2.child_by_field_name("right")
                    if op is not None and _js_text(op, content_bytes) in {"||", "??"}:
                        fb_val = _js_static_string_value(right, content_bytes)
                        if fb_val is not None and len(fb_val) >= 4:
                            raw_secret = fb_val
                            secret_node = right
                            is_fallback = True

                if raw_secret is not None:
                    line_no = _js_lines(secret_node, content_bytes)[0]
                    safe_line = _redact_js_secret_line(
                        raw_lines_bytes, line_no, secret_node, raw_secret
                    )
                    seq += 1
                    findings.append(
                        MisconfigAuditRecord(
                            audit_id=f"MIS-{seq:03d}",
                            category="JWT_WEAK_CONFIG",
                            severity="HIGH",
                            source="STATIC_CONFIG",
                            title=(
                                "Hardcoded fallback secret passed to jwt.sign/jwt.verify"
                                if is_fallback
                                else "Hardcoded string secret passed to jwt.sign/jwt.verify"
                            ),
                            detail=(
                                "Hardcoded JWT signing secret enables token forgery if "
                                "code leaks."
                            ),
                            target_or_file=rel_posix,
                            line=line_no,
                            evidence_excerpt=redact_text(safe_line, max_chars=240),
                            is_deploy_blocker=True,
                        )
                    )

            # 3a. res.cookie(...) / response.cookie(...) / *.setCookie(...)
            is_cookie_method = (
                prop_name == "cookie" and obj_name in {"res", "response"}
            ) or (prop_name in _COOKIE_METHOD_CALLS)
            if is_cookie_method:
                for arg in call_args:
                    for bad_pair in _js_find_insecure_cookie_pairs(
                        _js_unwrap_parens(arg), content_bytes
                    ):
                        line_no = _js_lines(bad_pair, content_bytes)[0]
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
                                detail="Cookies without httpOnly/secure are exposed to XSS/MITM.",
                                target_or_file=rel_posix,
                                line=line_no,
                                evidence_excerpt=redact_text(_raw_line(line_no), max_chars=240),
                                is_deploy_blocker=False,
                            )
                        )

        # 3b. Bare session(...) / cookieSession(...) / expressSession(...) / set_cookie(...)
        elif fn.type == "identifier" and _js_text(fn, content_bytes) in _COOKIE_BARE_CALLS:
            for arg in call_args:
                for bad_pair in _js_find_insecure_cookie_pairs(
                    _js_unwrap_parens(arg), content_bytes
                ):
                    line_no = _js_lines(bad_pair, content_bytes)[0]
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
                            detail="Cookies without httpOnly/secure are exposed to XSS/MITM.",
                            target_or_file=rel_posix,
                            line=line_no,
                            evidence_excerpt=redact_text(_raw_line(line_no), max_chars=240),
                            is_deploy_blocker=False,
                        )
                    )

    return findings, seq


def _mapping_has_debug_true(obj: Any, *, max_depth: int = 32) -> bool:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            continue
        if isinstance(current, dict):
            for k, v in current.items():
                if isinstance(k, str) and k.casefold() in {
                    "scripts",
                    "dependencies",
                    "devdependencies",
                }:
                    continue
                if isinstance(k, str) and k.casefold() == "debug" and v is True:
                    return True
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return False


def _audit_yaml_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    try:
        parsed = safe_yaml_load(text)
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
    parsed = safe_json_loads(text)
    if parsed is None:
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
    raw_root = Path(repo_root)
    if is_symlink_or_junction(raw_root):
        return ()
    root = raw_root.resolve()
    if not root.is_dir():
        return ()

    results: list[MisconfigAuditRecord] = []
    seq = 0
    for fpath in iter_repo_files(root, skip_dirs=IGNORED_DIRS):
        try:
            rel = fpath.relative_to(root)
        except ValueError:
            continue
        if _is_test_file(rel):
            continue
        suffix = fpath.suffix.lower()
        is_code = suffix == ".py" or suffix in _JS_SUFFIXES
        is_yaml = suffix in _YAML_SUFFIXES
        is_json = suffix == ".json"
        if not (is_code or is_yaml or is_json):
            continue
        if (is_yaml or is_json) and _is_example_or_sample_config(rel):
            continue
        text = read_repo_text_safe(root, rel, max_bytes=_MAX_FILE_BYTES, check_exposure=True)
        if text is None:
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
