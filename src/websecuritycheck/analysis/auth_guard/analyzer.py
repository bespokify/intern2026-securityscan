"""Static route middleware/decorator auth-guard coverage analyzer (Contract B)."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path

from websecuritycheck.analysis.route_binding.binder import _scan_repository_routes

from .models import AuthGuardScanResult, AuthGuardSurfaceRecord

_AUTH_HINT_RE = re.compile(
    r"\b([A-Za-z0-9_.]*(?:auth|jwt|token|session|login|guard|protect|verify|"
    r"require_?auth|is_?authenticated|permission|role|acl|passport|"
    r"current_?user|super_?user|security)"
    r"[A-Za-z0-9_.]*)\b",
    re.IGNORECASE,
)

_PY_DEPENDS_RE = re.compile(r"(?:Depends|Security)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)")
_PY_TYPE_ANNOTATION_RE = re.compile(r":\s*([A-Za-z_][A-Za-z0-9_.]*)")
_PY_DECORATOR_RE = re.compile(r"^\s*@([A-Za-z_][A-Za-z0-9_.]*)")
_JS_ROUTE_ARGS_RE = re.compile(
    r"""\.(?:get|post|put|patch|delete|all)\s*\(\s*['"`][^'"`]+['"`]\s*,([^\n]+)"""
)
_JS_ROUTER_USE_AUTH_RE = re.compile(
    r"""(?:router|app)\.use\s*\(\s*(?:['"`]([^'"`]+)['"`]\s*,\s*)?([A-Za-z_][A-Za-z0-9_.$]*)"""
)

_PUBLIC_PATH_TOKENS = (
    "/health",
    "/ping",
    "/status",
    "/ready",
    "/metrics",
    "/login",
    "/signin",
    "/sign-in",
    "/register",
    "/signup",
    "/sign-up",
    "/logout",
    "/signout",
    "/forgot",
    "/reset",
    "/public",
    "/static",
    "/assets",
    "/docs",
    "/openapi",
    "/swagger",
    "/favicon",
)

_SENSITIVE_PATH_TOKENS = (
    "/admin",
    "/user",
    "/account",
    "/order",
    "/payment",
    "/billing",
    "/export",
    "/internal",
    "/profile",
    "/settings",
    "/role",
)


def _route_group_prefix(path: str) -> str:
    segs = [s for s in path.strip("/").split("/") if s and not s.startswith(("{", ":"))]
    if len(segs) >= 2:
        return "/" + "/".join(segs[:2])
    if len(segs) == 1:
        return "/" + segs[0]
    return "/"


def _is_likely_public(path: str, method: str = "GET") -> bool:
    low = path.casefold().rstrip("/")
    if low in {"", "/"}:
        return True
    # Standard REST user registration endpoints (e.g., POST /users, POST /api/users)
    if method.upper() == "POST" and low.endswith("/users"):
        return True
    return any(tok in low for tok in _PUBLIC_PATH_TOKENS)


def _extract_python_auth_guards(
    lines: list[str], start_line: int, end_line: int
) -> tuple[str, ...]:
    # Inspect decorators immediately above def + function signature/first lines.
    dec_start = max(0, start_line - 6)
    sig_end = min(len(lines), min(end_line, start_line + 8))
    guards: list[str] = []

    for idx in range(dec_start, sig_end):
        line = lines[idx]
        for m in _PY_DECORATOR_RE.finditer(line):
            dec_name = m.group(1)
            if _AUTH_HINT_RE.search(dec_name):
                guards.append(dec_name)
        for m in _PY_DEPENDS_RE.finditer(line):
            dep_name = m.group(1)
            if _AUTH_HINT_RE.search(dep_name):
                guards.append(dep_name)
        for m in _PY_TYPE_ANNOTATION_RE.finditer(line):
            ann_name = m.group(1)
            if _AUTH_HINT_RE.search(ann_name):
                guards.append(ann_name)
    return tuple(dict.fromkeys(guards))


def _extract_js_file_use_guards(text: str) -> list[tuple[str, str]]:
    guards: list[tuple[str, str]] = []
    for m in _JS_ROUTER_USE_AUTH_RE.finditer(text):
        prefix = m.group(1) or "/"
        mw = m.group(2)
        if _AUTH_HINT_RE.search(mw):
            guards.append((prefix, mw))
    return guards


def _extract_js_auth_guards(
    lines: list[str],
    start_line: int,
    path: str,
    file_use_guards: list[tuple[str, str]],
) -> tuple[str, ...]:
    guards: list[str] = []
    for prefix, mw in file_use_guards:
        if prefix == "/" or path.startswith(prefix):
            guards.append(mw)

    # Check the route registration line (and up to 2 lines below for multiline calls).
    lo = max(0, start_line - 1)
    hi = min(len(lines), start_line + 2)
    snippet = " ".join(lines[lo:hi])
    for m in _JS_ROUTE_ARGS_RE.finditer(snippet):
        arg_chunk = m.group(1)
        for hm in _AUTH_HINT_RE.finditer(arg_chunk):
            guards.append(hm.group(1))
    return tuple(dict.fromkeys(guards))


def analyze_auth_guard_surface(repo_root: str | Path) -> AuthGuardScanResult:
    """Analyze route middleware/decorator auth coverage across a repository (Contract B)."""
    root = Path(repo_root).resolve()
    if not root.is_dir():
        return AuthGuardScanResult()

    raw_routes, _, _ = _scan_repository_routes(root)
    if not raw_routes:
        return AuthGuardScanResult()

    file_lines_cache: dict[str, list[str]] = {}
    js_use_guards_cache: dict[str, list[tuple[str, str]]] = {}

    preliminary: list[dict[str, object]] = []
    group_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # [protected, total]

    sorted_routes = sorted(
        raw_routes,
        key=lambda x: (x.path_template, x.methods, x.file_path, x.start_line),
    )
    for r in sorted_routes:
        rel = r.file_path
        if rel not in file_lines_cache:
            fpath = root / rel
            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                content = ""
            file_lines_cache[rel] = content.splitlines()
            if not rel.endswith(".py"):
                js_use_guards_cache[rel] = _extract_js_file_use_guards(content)

        lines = file_lines_cache[rel]
        if rel.endswith(".py"):
            mws = _extract_python_auth_guards(lines, r.start_line, r.end_line)
        else:
            mws = _extract_js_auth_guards(
                lines,
                r.start_line,
                r.path_template,
                js_use_guards_cache.get(rel, []),
            )

        methods = r.methods or ("GET",)
        group_prefix = _route_group_prefix(r.path_template)
        has_auth = bool(mws)

        for method in methods:
            is_pub = _is_likely_public(r.path_template, method)
            if not is_pub:
                group_counts[group_prefix][1] += 1
                if has_auth:
                    group_counts[group_prefix][0] += 1
            preliminary.append(
                {
                    "method": method.upper(),
                    "path": r.path_template,
                    "file_path": rel,
                    "start_line": r.start_line,
                    "end_line": r.end_line,
                    "has_auth": has_auth,
                    "mws": mws,
                    "group_prefix": group_prefix,
                    "is_pub": is_pub,
                }
            )

    records: list[AuthGuardSurfaceRecord] = []
    anomalies: list[AuthGuardSurfaceRecord] = []
    for idx, item in enumerate(preliminary, start=1):
        prefix = str(item["group_prefix"])
        prot, total = group_counts.get(prefix, [0, 0])
        ratio = round(prot / total, 4) if total > 0 else 0.0
        method = str(item["method"])
        path = str(item["path"])
        has_auth = bool(item["has_auth"])
        is_pub = bool(item["is_pub"])

        is_sensitive_path = any(tok in path.casefold() for tok in _SENSITIVE_PATH_TOKENS)
        is_mutating = method in {"POST", "PUT", "PATCH", "DELETE"}
        is_anomalous = (
            not has_auth
            and not is_pub
            and (ratio >= 0.5 or is_sensitive_path or is_mutating)
        )

        rec = AuthGuardSurfaceRecord(
            route_id=f"AG-{idx:03d}",
            method=method,
            path=path,
            file_path=str(item["file_path"]),
            start_line=int(item["start_line"]),  # type: ignore[arg-type]
            end_line=int(item["end_line"]),  # type: ignore[arg-type]
            has_auth_middleware=has_auth,
            middleware_names=tuple(item["mws"]),  # type: ignore[arg-type]
            route_group_prefix=prefix,
            route_group_auth_ratio=ratio,
            is_likely_public_path=is_pub,
            is_anomalous_unprotected=is_anomalous,
        )
        records.append(rec)
        if is_anomalous:
            anomalies.append(rec)

    return AuthGuardScanResult(records=tuple(records), anomalies=tuple(anomalies))


__all__ = ["analyze_auth_guard_surface"]
