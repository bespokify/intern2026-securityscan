"""JavaScript/TypeScript AST misconfiguration rules for static repository auditing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from websecuritycheck.analysis.ast_taint.js_ts_ast_utils import (
    _js_lines,
    _js_parse,
    _js_text,
    _js_unwrap_parens,
    iter_ts_nodes,
    ts_string_literal,
)
from websecuritycheck.policy.redaction import redact_text

from .models import MisconfigAuditRecord

_TS_SUFFIXES = frozenset({".ts", ".tsx"})
_COOKIE_BARE_CALLS = frozenset(
    {"session", "cookieSession", "expressSession", "set_cookie", "setCookie"}
)
_COOKIE_METHOD_CALLS = frozenset({"set_cookie", "setCookie"})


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
    for sub in iter_ts_nodes(node):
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
    """Audit a single JS/TS source file for stack leaks, weak JWT secrets, and cookies."""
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
    for node in iter_ts_nodes(tree.root_node):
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

                pure_val = ts_string_literal(arg2, content_bytes)
                if pure_val is not None and len(pure_val) >= 6:
                    raw_secret = pure_val
                elif arg2 is not None and arg2.type == "binary_expression":
                    op = arg2.child_by_field_name("operator")
                    right = arg2.child_by_field_name("right")
                    if op is not None and _js_text(op, content_bytes) in {"||", "??"}:
                        fb_val = ts_string_literal(right, content_bytes)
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


__all__ = ["_audit_js_file"]
