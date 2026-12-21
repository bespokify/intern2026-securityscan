"""Static route middleware/decorator auth-guard coverage analyzer (Contract B)."""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import Path

from websecuritycheck.analysis.repo_fs import (
    IGNORED_DIRS,
    is_symlink_or_junction,
    iter_repo_files,
    read_repo_text_safe,
)
from websecuritycheck.analysis.route_binding.binder import (
    _resolve_python_import,
    _scan_repository_routes,
)

from .models import AuthGuardScanResult, AuthGuardSurfaceRecord

_AUTH_HINT_RE = re.compile(
    r"\b([A-Za-z0-9_.]*(?:auth|jwt|token|session|login|guard|protect|verify|"
    r"require_?auth|is_?authenticated|permission|role|acl|passport|"
    r"current_?user|super_?user|security)"
    r"[A-Za-z0-9_.]*)\b",
    re.IGNORECASE,
)

# Strict allowlist for FastAPI Annotated dependency type aliases (never DB Session/SessionDep
# or generic Pydantic payload schemas like RoleUpdate / TokenResetRequest).
_PY_AUTH_TYPE_ALIAS_RE = re.compile(
    r"^(?:current_?(?:active_?|super_?)?user|super_?user|authenticated_?user|"
    r"active_?user|auth_?user|admin_?user|auth_?context)$",
    re.IGNORECASE,
)

_PY_DEPENDS_RE = re.compile(r"(?:Depends|Security)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)")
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

_DEV_ENVIRONMENTS = frozenset({"local", "dev", "development", "test", "testing"})


def _is_dev_only_environment_test(test: ast.expr) -> bool:
    """Return whether *test* positively restricts execution to a dev environment."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    left = test.left
    if isinstance(left, ast.Attribute):
        name = left.attr
    elif isinstance(left, ast.Name):
        name = left.id
    else:
        return False
    low_name = name.casefold()
    if low_name not in {"environment", "env"} and not low_name.endswith(("_env", "_environment")):
        return False
    literal = test.comparators[0]
    if isinstance(literal, ast.Constant) and isinstance(literal.value, str):
        values = {literal.value.casefold()}
    elif isinstance(literal, (ast.Set, ast.Tuple, ast.List)):
        values = {
            item.value.casefold()
            for item in literal.elts
            if isinstance(item, ast.Constant) and isinstance(item.value, str)
        }
    else:
        return False
    return bool(values) and values <= _DEV_ENVIRONMENTS and isinstance(
        test.ops[0], (ast.Eq, ast.In)
    )


def _collect_dev_only_router_modules(repo_root: Path) -> frozenset[str]:
    """Find Python router modules mounted only inside positive dev guards."""
    known_py_files: set[str] = set()
    stem_to_paths: dict[str, list[str]] = defaultdict(list)
    for path in iter_repo_files(repo_root, suffixes=frozenset({".py"}), skip_dirs=IGNORED_DIRS):
        try:
            rel = path.relative_to(repo_root)
        except ValueError:
            continue
        rel_posix = rel.as_posix()
        known_py_files.add(rel_posix)
        stem_to_paths[path.stem].append(rel_posix)

    guarded_files: set[str] = set()
    unconditional_files: set[str] = set()
    for rel_posix in sorted(known_py_files):
        source_text = read_repo_text_safe(repo_root, rel_posix, check_exposure=False)
        if source_text is None:
            continue
        try:
            tree = ast.parse(source_text)
        except SyntaxError:
            continue

        imports: dict[str, str] = {}
        for stmt in ast.walk(tree):
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    local = alias.asname or alias.name
                    imports[local] = alias.name
                    if not alias.asname and "." in alias.name:
                        imports.setdefault(alias.name.split(".")[0], alias.name.split(".")[0])
            elif isinstance(stmt, ast.ImportFrom):
                prefix_dots = "." * (stmt.level or 0)
                base_mod = f"{prefix_dots}{stmt.module or ''}"
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    if stmt.module is None and stmt.level:
                        imports[local] = f"{prefix_dots}{alias.name}"
                    elif base_mod:
                        imports[local] = f"{base_mod}.{alias.name}"
                    else:
                        imports[local] = alias.name

        guarded_nodes: set[int] = set()
        for if_node in ast.walk(tree):
            if isinstance(if_node, ast.If) and _is_dev_only_environment_test(if_node.test):
                for body_stmt in if_node.body:
                    guarded_nodes.update(
                        id(child) for child in ast.walk(body_stmt) if isinstance(child, ast.Call)
                    )

        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            fn = call.func
            if not isinstance(fn, ast.Attribute) or fn.attr != "include_router" or not call.args:
                continue
            target = call.args[0]
            if not (isinstance(target, ast.Attribute) and target.attr == "router"):
                continue
            module = target.value
            dotted_name = ""
            if isinstance(module, ast.Name):
                local_name = module.id
            elif isinstance(module, ast.Attribute):
                local_name = module.attr
                parts: list[str] = []
                cur: ast.AST = module
                while isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                if isinstance(cur, ast.Name):
                    parts.append(cur.id)
                    dotted_name = ".".join(reversed(parts))
            else:
                continue

            resolved: str | None = None
            mod_spec = imports.get(dotted_name) or imports.get(local_name)
            if mod_spec:
                resolved = _resolve_python_import(rel_posix, mod_spec, known_py_files)
            elif local_name not in imports:
                cands = stem_to_paths.get(local_name, [])
                if len(cands) == 1:
                    resolved = cands[0]
            if resolved:
                (guarded_files if id(call) in guarded_nodes else unconditional_files).add(resolved)

    return frozenset(guarded_files - unconditional_files)


def _route_group_prefix(path: str) -> str:
    segs = [s for s in path.strip("/").split("/") if s and not s.startswith(("{", ":"))]
    if len(segs) >= 2:
        return "/" + "/".join(segs[:2])
    if len(segs) == 1:
        return "/" + segs[0]
    return "/"


_PUBLIC_REGISTER_PATHS = frozenset({"/users", "/api/users", "/api/v1/users", "/v1/users"})


def _is_likely_public(path: str, method: str = "GET") -> bool:
    low = path.casefold().rstrip("/")
    if low in {"", "/"}:
        return True
    # Standard non-admin REST user registration endpoints
    if method.upper() == "POST" and low in _PUBLIC_REGISTER_PATHS:
        return True
    return any(tok in low for tok in _PUBLIC_PATH_TOKENS)


def _extract_depends_auth_from_ast(node: ast.AST) -> list[str]:
    guards: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn_name = (
                sub.func.attr
                if isinstance(sub.func, ast.Attribute)
                else (sub.func.id if isinstance(sub.func, ast.Name) else "")
            )
            if fn_name in {"Depends", "Security"} and sub.args:
                dep_txt = ast.unparse(sub.args[0]) if hasattr(ast, "unparse") else ""
                if dep_txt and _AUTH_HINT_RE.search(dep_txt):
                    guards.append(dep_txt)
    return guards


def _extract_python_auth_guards(
    lines: list[str],
    start_line: int,
    end_line: int,
    *,
    py_tree: ast.AST | None = None,
) -> tuple[str, ...]:
    guards: list[str] = []

    if py_tree is not None:
        target_fn: ast.FunctionDef | ast.AsyncFunctionDef | None = None
        for node in ast.walk(py_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                dec_lines = [d.lineno for d in node.decorator_list]
                fn_start = min(dec_lines) if dec_lines else node.lineno
                if fn_start <= start_line <= (node.end_lineno or node.lineno):
                    target_fn = node
                    break

        if target_fn is not None:
            for dec in target_fn.decorator_list:
                dec_txt = ast.unparse(dec) if hasattr(ast, "unparse") else ""
                base_name = dec_txt.split("(", 1)[0].strip()
                if base_name and _AUTH_HINT_RE.search(base_name):
                    guards.append(base_name)
                guards.extend(_extract_depends_auth_from_ast(dec))

            all_args = (
                list(target_fn.args.posonlyargs)
                + list(target_fn.args.args)
                + list(target_fn.args.kwonlyargs)
            )
            for arg in all_args:
                if arg.annotation is not None:
                    guards.extend(_extract_depends_auth_from_ast(arg.annotation))
                    for sub in ast.walk(arg.annotation):
                        if isinstance(sub, ast.Name) and _PY_AUTH_TYPE_ALIAS_RE.match(sub.id):
                            guards.append(sub.id)
                        elif isinstance(sub, ast.Attribute) and _PY_AUTH_TYPE_ALIAS_RE.match(
                            sub.attr
                        ):
                            guards.append(sub.attr)
            for default in list(target_fn.args.defaults) + [
                d for d in target_fn.args.kw_defaults if d is not None
            ]:
                guards.extend(_extract_depends_auth_from_ast(default))

            return tuple(dict.fromkeys(guards))

    # Fallback when AST is unavailable: decorators and Depends/Security calls only.
    dec_start = max(0, start_line - 6)
    sig_end = min(len(lines), min(end_line, start_line + 5))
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
    raw_root = Path(repo_root)
    if is_symlink_or_junction(raw_root):
        return AuthGuardScanResult()
    root = raw_root.resolve()
    if not root.is_dir():
        return AuthGuardScanResult()

    raw_routes, _, _ = _scan_repository_routes(root)
    if not raw_routes:
        return AuthGuardScanResult()

    file_lines_cache: dict[str, list[str]] = {}
    py_tree_cache: dict[str, ast.AST | None] = {}
    js_use_guards_cache: dict[str, list[tuple[str, str]]] = {}

    preliminary: list[dict[str, object]] = []
    group_counts: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # [protected, total]
    dev_only_modules = _collect_dev_only_router_modules(root)

    sorted_routes = sorted(
        raw_routes,
        key=lambda x: (x.path_template, x.methods, x.file_path, x.start_line),
    )
    for r in sorted_routes:
        rel = r.file_path
        if rel.replace("\\", "/") in dev_only_modules:
            continue
        if rel not in file_lines_cache:
            content = read_repo_text_safe(root, rel, check_exposure=False) or ""
            file_lines_cache[rel] = content.splitlines()
            if rel.endswith(".py"):
                try:
                    py_tree_cache[rel] = ast.parse(content, filename=rel)
                except SyntaxError:
                    py_tree_cache[rel] = None
            else:
                js_use_guards_cache[rel] = _extract_js_file_use_guards(content)

        lines = file_lines_cache[rel]
        if rel.endswith(".py"):
            mws = _extract_python_auth_guards(
                lines,
                r.start_line,
                r.end_line,
                py_tree=py_tree_cache.get(rel),
            )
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
