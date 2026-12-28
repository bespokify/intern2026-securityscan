"""Python AST intra-procedural & 1-hop helper backward taint slicer and dispatcher entrypoint."""

from __future__ import annotations

import ast
import posixpath
import re
from dataclasses import dataclass, replace
from pathlib import Path

from websecuritycheck.domain.analysis_models import SinkKind
from websecuritycheck.domain.enums import InputLocation

from .call_index import (
    DEFAULT_MAX_HOP_DEPTH,
    RepoAstCache,
    TaintHopBudget,
    TaintHopState,
)
from .js_ts_tracer import _analyze_js_ts_sink
from .models import (
    _JS_SUFFIXES,
    _NUMERIC_COERCION_FUNCS,
    _STRING_PROPAGATOR_METHODS,
    _TS_SUFFIXES,
    SINK_TAINT_SPECS,
    AstTaintTraceResult,
    ResolvedTaintInput,
    _regex_guard_is_strict,
    _resolve_repo_file,
    _route_path_params,
    deduplicate_resolved_inputs,
)

_PY_ROUTE_DECORATOR_METHODS = frozenset(
    {"route", "get", "post", "put", "delete", "patch", "options", "head"}
)
_PY_FASTAPI_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})
_PY_NON_INPUT_PARAMS = frozenset(
    {"self", "cls", "request", "req", "response", "res", "db", "session", "conn", "cursor"}
)
_PY_NON_INPUT_ANNOTATIONS = frozenset(
    {
        "Request",
        "Response",
        "WebSocket",
        "BackgroundTasks",
        "Session",
        "AsyncSession",
        "Connection",
        "Engine",
    }
)
_PY_SUBPROCESS_FUNCS = frozenset({"run", "Popen", "call", "check_output", "check_call"})


def _py_is_static_expr(node: ast.AST | None) -> bool:
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return not any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp):
        return _py_is_static_expr(node.left) and _py_is_static_expr(node.right)
    return False


def _py_chain(node: ast.AST) -> tuple[ast.AST, list[str]]:
    parts: list[str] = []
    curr = node
    while True:
        if isinstance(curr, ast.Attribute):
            parts.append(curr.attr)
            curr = curr.value
        elif isinstance(curr, ast.Subscript):
            slc = curr.slice
            if isinstance(slc, ast.Constant) and isinstance(slc.value, str):
                parts.append(slc.value)
                curr = curr.value
            else:
                return node, []
        else:
            break
    parts.reverse()
    return curr, parts


_SAFE_PY_RE_FLAGS = frozenset(
    {"I", "IGNORECASE", "A", "ASCII", "S", "DOTALL", "X", "VERBOSE", "U", "UNICODE"}
)


def _is_safe_py_regex_flag_expr(node: ast.AST) -> bool:
    """Return True only for statically known non-multiline Python ``re`` flag expressions."""
    if isinstance(node, ast.Attribute):
        return (
            isinstance(node.value, ast.Name)
            and node.value.id == "re"
            and node.attr in _SAFE_PY_RE_FLAGS
        )
    if isinstance(node, ast.Name):
        return node.id in _SAFE_PY_RE_FLAGS
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(
        node.value, bool
    ):
        return (node.value & re.MULTILINE) == 0
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_safe_py_regex_flag_expr(node.left) and _is_safe_py_regex_flag_expr(node.right)
    return False


def _py_regex_call_flags_safe(call: ast.Call) -> bool:
    """Reject multiline or unknown/dynamic flags on Python ``re`` guard calls."""
    if any(isinstance(arg, ast.Starred) for arg in call.args):
        return False
    if any(kw.arg is None for kw in call.keywords):
        return False
    flag_nodes: list[ast.AST] = []
    if len(call.args) >= 3:
        flag_nodes.append(call.args[2])
    for kw in call.keywords:
        if kw.arg == "flags":
            flag_nodes.append(kw.value)
    return all(_is_safe_py_regex_flag_expr(node) for node in flag_nodes)


def _py_check_guard_vars(if_node: ast.If) -> set[str]:
    """Detect pre-sink early-return/raise numeric regex guard on variables."""
    if not any(isinstance(s, (ast.Return, ast.Raise)) for s in if_node.body):
        return set()
    test = if_node.test
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = test.operand
        if (
            isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Attribute)
            and inner.func.attr in {"match", "fullmatch"}
            and len(inner.args) >= 2
        ):
            pat = inner.args[0]
            if (
                isinstance(pat, ast.Constant)
                and isinstance(pat.value, str)
                and _regex_guard_is_strict(pat.value)
                and _py_regex_call_flags_safe(inner)
                and isinstance(inner.args[1], ast.Name)
            ):
                return {inner.args[1].id}
    return set()


def _py_classify_request_container(
    obj: ast.AST,
    defs: dict[str, list[tuple[int, ast.AST]]],
    line: int,
    param_path: str,
    visited: frozenset[str],
) -> tuple[InputLocation, str, int] | None:
    if isinstance(obj, ast.Await):
        obj = obj.value

    if (
        isinstance(obj, ast.Call)
        and isinstance(obj.func, ast.Attribute)
        and obj.func.attr in {"get_json", "json"}
        and isinstance(obj.func.value, ast.Name)
        and obj.func.value.id in {"request", "req"}
    ):
        return InputLocation.JSON_BODY, f"body.{param_path}", getattr(obj, "lineno", line)

    if (
        isinstance(obj, ast.Attribute)
        and isinstance(obj.value, ast.Name)
        and obj.value.id in {"request", "req"}
    ):
        attr = obj.attr
        mapping = {
            "args": (InputLocation.QUERY, f"request.args.get('{param_path}')"),
            "query_params": (InputLocation.QUERY, f"request.query_params.get('{param_path}')"),
            "path_params": (InputLocation.PATH, f"request.path_params['{param_path}']"),
            "form": (InputLocation.FORM, f"request.form.get('{param_path}')"),
            "headers": (InputLocation.HEADER, f"request.headers.get('{param_path}')"),
            "cookies": (InputLocation.COOKIE, f"request.cookies.get('{param_path}')"),
            "view_args": (InputLocation.PATH, f"request.view_args['{param_path}']"),
            "json": (InputLocation.JSON_BODY, f"body.{param_path}"),
            "GET": (InputLocation.QUERY, f"request.GET.get('{param_path}')"),
            "POST": (InputLocation.FORM, f"request.POST.get('{param_path}')"),
            "COOKIES": (InputLocation.COOKIE, f"request.COOKIES.get('{param_path}')"),
            "META": (InputLocation.HEADER, f"request.META['{param_path}']"),
        }
        if attr in mapping:
            loc, snip = mapping[attr]
            return loc, snip, getattr(obj, "lineno", line)

    if isinstance(obj, ast.Name) and obj.id not in visited:
        assigns = [pair for pair in defs.get(obj.id, ()) if pair[0] <= line]
        if assigns:
            def_line, def_expr = max(assigns, key=lambda p: p[0])
            res = _py_classify_request_container(
                def_expr, defs, def_line, param_path, visited | {obj.id}
            )
            if res is not None:
                return res[0], res[1], res[2]
    return None


def _py_match_direct_source(
    node: ast.AST,
    defs: dict[str, list[tuple[int, ast.AST]]],
    use_line: int,
    visited: frozenset[str],
) -> ResolvedTaintInput | None:
    line = getattr(node, "lineno", use_line)

    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "get"
        and node.args
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, str)
    ):
        param = node.args[0].value
        if not param or not param.strip():
            return None
        obj = node.func.value
        loc_and_snip = _py_classify_request_container(obj, defs, line, param, visited)
        if loc_and_snip is not None:
            loc, snip, src_l = loc_and_snip
            return ResolvedTaintInput(
                location=loc,
                parameter_name=param,
                accessor_snippet=snip,
                source_file="",
                source_line=src_l,
            )

    if isinstance(node, ast.Subscript):
        root, chain = _py_chain(node)
        if chain:
            joined = ".".join(p for p in chain if p)
            if not joined or not joined.strip():
                return None
            loc_and_snip = _py_classify_request_container(root, defs, line, joined, visited)
            if loc_and_snip is not None:
                loc, snip, src_l = loc_and_snip
                return ResolvedTaintInput(
                    location=loc,
                    parameter_name=joined,
                    accessor_snippet=snip,
                    source_file="",
                    source_line=src_l,
                )

    return None


def _py_route_decorator_info(
    fn_node: ast.AST,
) -> tuple[str | None, bool]:
    """Return (decorator_route_path, is_fastapi_style_http_decorator) for `fn_node`."""
    if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None, False
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
            attr = dec.func.attr.lower()
            if attr in _PY_ROUTE_DECORATOR_METHODS:
                path_val = (
                    dec.args[0].value
                    if dec.args
                    and isinstance(dec.args[0], ast.Constant)
                    and isinstance(dec.args[0].value, str)
                    else None
                )
                return path_val, attr in _PY_FASTAPI_HTTP_METHODS
    return None, False


def _py_default_call_name(default_node: ast.AST | None) -> str | None:
    if isinstance(default_node, ast.Call):
        if isinstance(default_node.func, ast.Name):
            return default_node.func.id
        if isinstance(default_node.func, ast.Attribute):
            return default_node.func.attr
    return None


def _py_annotation_is_non_input(annotation: ast.AST | None) -> bool:
    """Return True when a FastAPI parameter type annotation denotes a framework/DI object."""
    if annotation is None:
        return False
    for node in ast.walk(annotation):
        if isinstance(node, ast.Name) and node.id in _PY_NON_INPUT_ANNOTATIONS:
            return True
        if isinstance(node, ast.Attribute) and node.attr in _PY_NON_INPUT_ANNOTATIONS:
            return True
    return False


def _py_extract_handler_param_sources(
    fn_node: ast.AST,
    route_path: str | None,
) -> dict[str, ResolvedTaintInput]:
    """Infer HTTP input sources for FastAPI/Flask route handler function parameters."""
    if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {}
    dec_path, is_fastapi_http = _py_route_decorator_info(fn_node)
    if dec_path is None and not route_path:
        return {}

    path_params = set(_route_path_params(route_path)) | set(_route_path_params(dec_path))
    pos_args = list(fn_node.args.args)
    defaults = list(fn_node.args.defaults)
    pad = len(pos_args) - len(defaults)
    param_defaults: list[tuple[ast.arg, ast.AST | None]] = [
        (arg, defaults[idx - pad] if idx >= pad else None) for idx, arg in enumerate(pos_args)
    ]
    for kw_arg, kw_def in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults, strict=False):
        param_defaults.append((kw_arg, kw_def))

    marker_map: dict[str, tuple[InputLocation, str]] = {
        "Query": (InputLocation.QUERY, "request.args.get('{name}')"),
        "Path": (InputLocation.PATH, "route.params.{name}"),
        "Header": (InputLocation.HEADER, "request.headers.get('{name}')"),
        "Cookie": (InputLocation.COOKIE, "request.cookies.get('{name}')"),
        "Form": (InputLocation.FORM, "request.form.get('{name}')"),
        "Body": (InputLocation.JSON_BODY, "body.{name}"),
    }

    sources: dict[str, ResolvedTaintInput] = {}
    for arg, default_node in param_defaults:
        name = arg.arg
        if name in _PY_NON_INPUT_PARAMS or _py_annotation_is_non_input(arg.annotation):
            continue
        def_call = _py_default_call_name(default_node)
        if def_call == "Depends":
            continue
        src_line = int(getattr(arg, "lineno", fn_node.lineno))
        if name in path_params:
            sources[name] = ResolvedTaintInput(
                location=InputLocation.PATH,
                parameter_name=name,
                accessor_snippet=f"route.params.{name}",
                source_file="",
                source_line=src_line,
            )
        elif def_call in marker_map:
            loc, tpl = marker_map[def_call]
            sources[name] = ResolvedTaintInput(
                location=loc,
                parameter_name=name,
                accessor_snippet=tpl.format(name=name),
                source_file="",
                source_line=src_line,
            )
        elif is_fastapi_http:
            sources[name] = ResolvedTaintInput(
                location=InputLocation.QUERY,
                parameter_name=name,
                accessor_snippet=f"request.args.get('{name}')",
                source_file="",
                source_line=src_line,
            )
    return sources


def _py_collect_active_defs_and_guards(
    enclosing_fn: ast.AST,
    sink_line: int,
) -> tuple[dict[str, list[tuple[int, ast.AST]]], dict[str, int]]:
    defs: dict[str, list[tuple[int, ast.AST]]] = {}
    guards: dict[str, int] = {}

    def walk_active(stmt_list: list[ast.stmt]) -> None:
        for stmt in stmt_list:
            sl = getattr(stmt, "lineno", 0)
            el = getattr(stmt, "end_lineno", sl)
            if sl > sink_line:
                continue
            if isinstance(stmt, ast.If):
                in_body = stmt.body and stmt.body[0].lineno <= sink_line <= getattr(
                    stmt.body[-1], "end_lineno", sink_line
                )
                in_else = stmt.orelse and stmt.orelse[0].lineno <= sink_line <= getattr(
                    stmt.orelse[-1], "end_lineno", sink_line
                )
                if in_body:
                    walk_active(stmt.body)
                elif in_else:
                    walk_active(stmt.orelse)
                elif el < sink_line:
                    for gv in _py_check_guard_vars(stmt):
                        guards[gv] = max(guards.get(gv, 0), sl)
            elif isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        defs.setdefault(tgt.id, []).append((sl, stmt.value))
            elif (
                isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value
            ):
                defs.setdefault(stmt.target.id, []).append((sl, stmt.value))
            elif isinstance(stmt, ast.Try):
                walk_active(stmt.body)
                for h in stmt.handlers:
                    if h.lineno <= sink_line <= getattr(h, "end_lineno", sink_line):
                        walk_active(h.body)

    walk_active(getattr(enclosing_fn, "body", []))
    return defs, guards


def _py_find_enclosing_fn(mod: ast.Module, target_line: int) -> ast.AST:
    enclosing_fn: ast.AST = mod
    best_span_len = 10**9
    for node in ast.walk(mod):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            s_l = node.lineno
            e_l = getattr(node, "end_lineno", s_l)
            if s_l <= target_line <= e_l and (e_l - s_l) < best_span_len:
                enclosing_fn = node
                best_span_len = e_l - s_l
    return enclosing_fn


def _py_is_sink_sanitizer(
    call_node: ast.Call, sink_kind: SinkKind | None, *, in_where: bool
) -> bool:
    if sink_kind is None:
        return False
    spec = SINK_TAINT_SPECS.get(sink_kind)
    if spec is None or not spec.sanitizers:
        return False
    callee = (
        call_node.func.id
        if isinstance(call_node.func, ast.Name)
        else (call_node.func.attr if isinstance(call_node.func, ast.Attribute) else "")
    )
    if callee not in spec.sanitizers:
        return False
    return not (sink_kind == SinkKind.NOSQL_QUERY and callee == "str" and in_where)


_DEFAULT_PY_HOP_BUDGET = TaintHopBudget()


@dataclass(frozen=True, slots=True)
class _PyTraceContext:
    """Immutable per-sink tracing context for Python backward slicing."""

    file_path: str
    defs: dict[str, list[tuple[int, ast.AST]]]
    guards: dict[str, int]
    sink_kind: SinkKind | None = None
    handler_param_sources: dict[str, ResolvedTaintInput] | None = None
    mod: ast.Module | None = None
    enclosing_fn: ast.AST | None = None
    route_path: str | None = None
    helper_depth: int = 0
    repo_root: Path | None = None
    param_bindings: dict[str, tuple[ast.AST, _PyTraceContext, int]] | None = None
    budget: TaintHopBudget = _DEFAULT_PY_HOP_BUDGET
    hop_state: TaintHopState | None = None
    ast_cache: RepoAstCache | None = None
    visited_frames: frozenset[tuple[str, str, str]] = frozenset()


def _py_find_local_function(
    mod: ast.Module, fn_name: str
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    for node in mod.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn_name:
            return node
    return None


def _py_find_enclosing_class(
    mod: ast.Module, fn_node: ast.AST
) -> ast.ClassDef | None:
    for node in ast.walk(mod):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if item is fn_node:
                    return node
    return None


def _py_find_method_in_class(
    cls_node: ast.ClassDef, method_name: str
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    for item in cls_node.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == method_name:
            return item
    return None


def _py_resolve_import_target_file(
    caller_rel: str,
    module_name: str | None,
    level: int,
    known_files: tuple[str, ...],
) -> str | None:
    caller_dir = posixpath.dirname(caller_rel)
    candidates: list[str] = []
    if level > 0:
        cur = caller_dir
        for _ in range(level - 1):
            cur = posixpath.dirname(cur)
        if module_name:
            joined = posixpath.normpath(posixpath.join(cur, module_name.replace(".", "/")))
            candidates.extend([f"{joined}.py", f"{joined}/__init__.py"])
    elif module_name:
        target_dot = module_name
        for kf in known_files:
            no_ext = kf[:-3] if kf.endswith(".py") else kf
            kf_dot = no_ext.removesuffix("/__init__").replace("/", ".")
            if _py_module_matches_target(target_dot, kf_dot):
                return kf
        return None
    known_set = set(known_files)
    for cand in candidates:
        norm = cand[2:] if cand.startswith("./") else cand
        if norm in known_set:
            return norm
    return None


def _py_resolve_callee_function(
    func_node: ast.AST,
    ctx: _PyTraceContext,
) -> tuple[str, ast.Module, ast.FunctionDef | ast.AsyncFunctionDef, bool] | None:
    """Resolve same-file, same-class (`self.m`), or cross-file imported Python callee."""
    if ctx.mod is None:
        return None

    if isinstance(func_node, ast.Name):
        local_fn = _py_find_local_function(ctx.mod, func_node.id)
        if local_fn is not None:
            return ctx.file_path, ctx.mod, local_fn, False
        if ctx.ast_cache is None:
            return None
        known = ctx.ast_cache.list_source_files("python")
        for node in ast.walk(ctx.mod):
            if not isinstance(node, ast.ImportFrom):
                continue
            for alias in node.names:
                bound = alias.asname or alias.name
                if bound != func_node.id:
                    continue
                target_file = _py_resolve_import_target_file(
                    ctx.file_path, node.module, node.level, known
                )
                if target_file is None:
                    continue
                loaded = ctx.ast_cache.get_python_module(target_file)
                if loaded is None:
                    continue
                _, target_mod = loaded
                target_fn = _py_find_local_function(target_mod, alias.name)
                if target_fn is not None:
                    return target_file, target_mod, target_fn, False
        return None

    if isinstance(func_node, ast.Attribute):
        if isinstance(func_node.value, ast.Name) and func_node.value.id in {"self", "cls"}:
            if ctx.enclosing_fn is not None:
                encl_cls = _py_find_enclosing_class(ctx.mod, ctx.enclosing_fn)
                if encl_cls is not None:
                    meth = _py_find_method_in_class(encl_cls, func_node.attr)
                    if meth is not None:
                        return ctx.file_path, ctx.mod, meth, True
            return None

        if ctx.ast_cache is None:
            return None
        recv = _py_attr_chain_text(func_node.value)
        if not recv:
            return None
        known = ctx.ast_cache.list_source_files("python")
        for node in ast.walk(ctx.mod):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if bound != recv:
                        continue
                    target_file = _py_resolve_import_target_file(
                        ctx.file_path, alias.name, 0, known
                    )
                    if target_file is None:
                        continue
                    loaded = ctx.ast_cache.get_python_module(target_file)
                    if loaded is None:
                        continue
                    _, target_mod = loaded
                    target_fn = _py_find_local_function(target_mod, func_node.attr)
                    if target_fn is not None:
                        return target_file, target_mod, target_fn, False
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if bound != recv:
                        continue
                    mod_spec = (
                        f"{node.module}.{alias.name}" if node.module else alias.name
                    )
                    target_file = _py_resolve_import_target_file(
                        ctx.file_path, mod_spec, node.level, known
                    )
                    if target_file is None:
                        continue
                    loaded = ctx.ast_cache.get_python_module(target_file)
                    if loaded is None:
                        continue
                    _, target_mod = loaded
                    target_fn = _py_find_local_function(target_mod, func_node.attr)
                    if target_fn is not None:
                        return target_file, target_mod, target_fn, False
    return None


def _py_collect_return_exprs(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[tuple[int, ast.AST]]:
    returns: list[tuple[int, ast.AST]] = []

    def _walk(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.Return) and stmt.value is not None:
                returns.append((getattr(stmt, "lineno", fn_node.lineno), stmt.value))
            for child in ast.iter_child_nodes(stmt):
                if isinstance(child, ast.stmt):
                    _walk([child])

    _walk(fn_node.body)
    return returns


def _py_module_matches_target(mod_name: str, target_dot: str) -> bool:
    if not mod_name:
        return False
    if mod_name == target_dot:
        return True
    # Allow src-rooted package prefixes only for multi-segment imports (e.g. helpers.db).
    return "." in mod_name and target_dot.endswith(f".{mod_name}")


def _py_extract_imported_bindings(
    caller_rel: str,
    caller_mod: ast.Module,
    target_rel: str,
    helper_name: str,
) -> tuple[set[str], set[str]]:
    """Return `(direct_fn_aliases, module_aliases)` imported from `target_rel`."""
    target_no_ext = target_rel[:-3] if target_rel.endswith(".py") else target_rel
    target_dot = target_no_ext.removesuffix("/__init__").replace("/", ".")
    caller_dir = posixpath.dirname(caller_rel)
    direct_aliases: set[str] = set()
    module_aliases: set[str] = set()

    for node in ast.walk(caller_mod):
        if isinstance(node, ast.ImportFrom):
            base_matches = False
            rel_base_dir: str | None = None
            if node.level > 0:
                cur = caller_dir
                for _ in range(node.level - 1):
                    cur = posixpath.dirname(cur)
                rel_base_dir = cur
                if node.module:
                    mod_part = node.module.replace(".", "/")
                    joined = posixpath.normpath(posixpath.join(cur, mod_part))
                    base_matches = (
                        f"{joined}.py" == target_rel or f"{joined}/__init__.py" == target_rel
                    )
            elif node.module:
                base_matches = _py_module_matches_target(node.module, target_dot)

            if base_matches:
                for alias in node.names:
                    if alias.name == helper_name:
                        direct_aliases.add(alias.asname or alias.name)
            else:
                # Handle `from . import db` or `from helpers import db`
                for alias in node.names:
                    if node.level > 0 and node.module is None and rel_base_dir is not None:
                        joined = posixpath.normpath(posixpath.join(rel_base_dir, alias.name))
                        if f"{joined}.py" == target_rel or f"{joined}/__init__.py" == target_rel:
                            module_aliases.add(alias.asname or alias.name)
                    elif node.module:
                        cand_dot = f"{node.module}.{alias.name}"
                        if _py_module_matches_target(cand_dot, target_dot):
                            module_aliases.add(alias.asname or alias.name)

        elif isinstance(node, ast.Import):
            for alias in node.names:
                if _py_module_matches_target(alias.name, target_dot):
                    module_aliases.add(alias.asname or alias.name)

    return direct_aliases, module_aliases


def _py_attr_chain_text(node: ast.AST) -> str | None:
    parts: list[str] = []
    curr = node
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
        parts.reverse()
        return ".".join(parts)
    return None


def _py_collect_class_instance_vars(
    mod: ast.Module, class_aliases: set[str]
) -> set[str]:
    """Collect variable names assigned from ``ClassAlias(...)`` calls in ``mod``."""
    if not class_aliases:
        return set()
    vars_found: set[str] = set()
    for node in ast.walk(mod):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            fn = node.value.func
            matched = (isinstance(fn, ast.Name) and fn.id in class_aliases) or (
                isinstance(fn, ast.Attribute) and fn.attr in class_aliases
            )
            if matched:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        vars_found.add(tgt.id)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            fn = node.value.func
            if (isinstance(fn, ast.Name) and fn.id in class_aliases) or (
                isinstance(fn, ast.Attribute) and fn.attr in class_aliases
            ):
                vars_found.add(node.target.id)
    return vars_found


def _py_trace_local_import_callers(
    ctx: _PyTraceContext,
    helper_name: str,
    param_name: str,
    param_idx: int | None,
    trail: tuple[str, ...],
    in_where: bool,
    *,
    enclosing_class_name: str | None = None,
) -> tuple[list[ResolvedTaintInput], bool]:
    """Bounded multi-hop cross-file local-import caller search for Python helpers/methods."""
    if ctx.repo_root is None:
        return [], False
    cache = ctx.ast_cache or RepoAstCache(
        ctx.repo_root, max_files_scanned=ctx.budget.max_files_scanned
    )
    hop_state = ctx.hop_state or TaintHopState()
    hop_found: list[ResolvedTaintInput] = []
    hop_san = False
    sites_used = 0
    next_depth = ctx.helper_depth + 1

    for rel_posix in cache.list_source_files("python"):
        if sites_used >= ctx.budget.max_call_sites_per_hop:
            break
        if rel_posix == ctx.file_path:
            continue
        loaded = cache.get_python_module(rel_posix)
        if loaded is None:
            continue
        caller_src, caller_mod = loaded
        if helper_name not in caller_src:
            continue
        direct_aliases, module_aliases = _py_extract_imported_bindings(
            rel_posix, caller_mod, ctx.file_path, helper_name
        )
        class_aliases: set[str] = set()
        if enclosing_class_name:
            cls_direct, cls_mod = _py_extract_imported_bindings(
                rel_posix, caller_mod, ctx.file_path, enclosing_class_name
            )
            class_aliases = cls_direct
            module_aliases |= cls_mod
        if not direct_aliases and not module_aliases and not class_aliases:
            continue
        instance_vars = _py_collect_class_instance_vars(caller_mod, class_aliases)

        for candidate in ast.walk(caller_mod):
            if sites_used >= ctx.budget.max_call_sites_per_hop:
                break
            if not isinstance(candidate, ast.Call):
                continue
            callee_match = False
            if isinstance(candidate.func, ast.Name):
                callee_match = candidate.func.id in direct_aliases
            elif isinstance(candidate.func, ast.Attribute) and candidate.func.attr == helper_name:
                val = candidate.func.value
                recv = _py_attr_chain_text(val)
                if (
                    recv is not None
                    and (recv in module_aliases or recv in class_aliases or recv in instance_vars)
                ) or (
                    isinstance(val, ast.Call)
                    and isinstance(val.func, ast.Name)
                    and val.func.id in class_aliases
                ):
                    callee_match = True
            if not callee_match:
                continue
            arg_expr: ast.AST | None = None
            for kw in candidate.keywords:
                if kw.arg == param_name:
                    arg_expr = kw.value
                    break
            if arg_expr is None and param_idx is not None and param_idx < len(candidate.args):
                arg_expr = candidate.args[param_idx]
            if arg_expr is None:
                continue
            c_line = getattr(candidate, "lineno", 1)
            caller_fn = _py_find_enclosing_fn(caller_mod, c_line)
            caller_fn_name = getattr(caller_fn, "name", f"line_{c_line}")
            frame_key = (rel_posix, caller_fn_name, f"call:{helper_name}:{param_name}")
            if frame_key in ctx.visited_frames:
                continue
            if not hop_state.try_consume_hop(next_depth, ctx.budget):
                break
            sites_used += 1
            c_defs, c_guards = _py_collect_active_defs_and_guards(caller_fn, c_line)
            caller_param_srcs = _py_extract_handler_param_sources(caller_fn, ctx.route_path)
            hop_step = f"{rel_posix}:{c_line} (call_arg: {helper_name}({param_name}))"
            caller_ctx = _PyTraceContext(
                file_path=rel_posix,
                defs=c_defs,
                guards=c_guards,
                sink_kind=ctx.sink_kind,
                handler_param_sources=caller_param_srcs,
                mod=caller_mod,
                enclosing_fn=caller_fn,
                route_path=ctx.route_path,
                helper_depth=next_depth,
                repo_root=ctx.repo_root,
                budget=ctx.budget,
                hop_state=hop_state,
                ast_cache=cache,
                visited_frames=ctx.visited_frames | {frame_key},
            )
            res, san = _py_resolve_expr(
                arg_expr,
                caller_ctx,
                use_line=c_line,
                visited=frozenset(),
                trail=(hop_step, *trail),
                in_where=in_where,
            )
            hop_found.extend(res)
            hop_san = hop_san or san

    return hop_found, hop_san and not hop_found


def _py_resolve_expr(
    node: ast.AST | None,
    ctx: _PyTraceContext,
    *,
    use_line: int,
    visited: frozenset[str],
    trail: tuple[str, ...],
    in_where: bool = False,
) -> tuple[list[ResolvedTaintInput], bool]:
    if node is None or _py_is_static_expr(node):
        return [], False

    if isinstance(node, ast.Name) and node.id in ctx.guards and ctx.guards[node.id] < use_line:
        return [], True

    direct = _py_match_direct_source(node, ctx.defs, use_line, visited)
    if direct is not None:
        src_step = f"{ctx.file_path}:{direct.source_line} (source: {direct.accessor_snippet})"
        return [
            direct.model_copy(
                update={"source_file": ctx.file_path, "propagation_steps": (src_step, *trail)}
            )
        ], False

    def _rec(
        target: ast.AST | None, *, next_where: bool = in_where
    ) -> tuple[list[ResolvedTaintInput], bool]:
        return _py_resolve_expr(
            target, ctx, use_line=use_line, visited=visited, trail=trail, in_where=next_where
        )

    if isinstance(node, ast.JoinedStr):
        all_found: list[ResolvedTaintInput] = []
        any_san = False
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                res, san = _rec(v.value)
                all_found.extend(res)
                any_san = any_san or san
        return all_found, any_san and not all_found

    if isinstance(node, ast.BinOp):
        res_l, san_l = _rec(node.left)
        res_r, san_r = _rec(node.right)
        combined = [*res_l, *res_r]
        return combined, (san_l or san_r) and not combined

    if isinstance(node, ast.IfExp):
        res_b, san_b = _rec(node.body)
        res_o, san_o = _rec(node.orelse)
        combined = [*res_b, *res_o]
        return combined, (san_b or san_o) and not combined

    if isinstance(node, ast.Dict):
        all_found = []
        any_san = False
        for k_node, v_node in zip(node.keys, node.values, strict=False):
            key_is_where = isinstance(k_node, ast.Constant) and k_node.value == "$where"
            if k_node is not None:
                res_k, san_k = _rec(k_node)
                all_found.extend(res_k)
                any_san = any_san or san_k
            res_v, san_v = _rec(v_node, next_where=(in_where or key_is_where))
            all_found.extend(res_v)
            any_san = any_san or san_v
        return all_found, any_san and not all_found

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        all_found = []
        any_san = False
        for elt in node.elts:
            res, san = _rec(elt)
            all_found.extend(res)
            any_san = any_san or san
        return all_found, any_san and not all_found

    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in _NUMERIC_COERCION_FUNCS:
            return [], True
        if _py_is_sink_sanitizer(node, ctx.sink_kind, in_where=in_where):
            return [], True
        if isinstance(node.func, ast.Name) and node.func.id == "str" and node.args:
            return _rec(node.args[0])
        if isinstance(node.func, ast.Attribute) and node.func.attr in _STRING_PROPAGATOR_METHODS:
            if node.func.attr == "format":
                out: list[ResolvedTaintInput] = []
                any_san = False
                for arg in [*node.args, *(k.value for k in node.keywords)]:
                    res, san = _rec(arg)
                    out.extend(res)
                    any_san = any_san or san
                return out, any_san and not out
            return _rec(node.func.value)
        # Bounded multi-hop same-file, same-class, & cross-file return-value helper tracing
        if ctx.mod is not None and isinstance(node.func, (ast.Name, ast.Attribute)):
            resolved_callee = _py_resolve_callee_function(node.func, ctx)
            if resolved_callee is not None:
                target_file, target_mod, target_fn, is_bound_method = resolved_callee
                ret_exprs = _py_collect_return_exprs(target_fn)
                frame_key = (target_file, target_fn.name, "ret")
                hop_state = ctx.hop_state or TaintHopState()
                next_depth = ctx.helper_depth + 1
                if (
                    ret_exprs
                    and frame_key not in ctx.visited_frames
                    and hop_state.try_consume_hop(next_depth, ctx.budget)
                ):
                    pos_params = [a.arg for a in target_fn.args.args]
                    if is_bound_method and pos_params and pos_params[0] in {"self", "cls"}:
                        pos_params = pos_params[1:]
                    kw_params = {a.arg for a in target_fn.args.kwonlyargs}
                    bindings: dict[str, tuple[ast.AST, _PyTraceContext, int]] = {}
                    caller_ctx_next = replace(
                        ctx,
                        helper_depth=next_depth,
                        hop_state=hop_state,
                    )
                    for idx, p_name in enumerate(pos_params):
                        if idx < len(node.args):
                            bindings[p_name] = (node.args[idx], caller_ctx_next, use_line)
                    for kw in node.keywords:
                        if kw.arg and (kw.arg in pos_params or kw.arg in kw_params):
                            bindings[kw.arg] = (kw.value, caller_ctx_next, use_line)
                    ret_found: list[ResolvedTaintInput] = []
                    ret_san = False
                    for ret_line, ret_expr in ret_exprs:
                        h_defs, h_guards = _py_collect_active_defs_and_guards(target_fn, ret_line)
                        helper_ctx = replace(
                            ctx,
                            file_path=target_file,
                            defs=h_defs,
                            guards=h_guards,
                            handler_param_sources={},
                            mod=target_mod,
                            enclosing_fn=target_fn,
                            helper_depth=next_depth,
                            param_bindings=bindings,
                            hop_state=hop_state,
                            visited_frames=ctx.visited_frames | {frame_key},
                        )
                        hop_step = f"{target_file}:{ret_line} (return_helper: {target_fn.name})"
                        res, san = _py_resolve_expr(
                            ret_expr,
                            helper_ctx,
                            use_line=ret_line,
                            visited=frozenset(),
                            trail=(hop_step, *trail),
                            in_where=in_where,
                        )
                        ret_found.extend(res)
                        ret_san = ret_san or san
                    return ret_found, ret_san and not ret_found

    if isinstance(node, ast.Name):
        if node.id in visited:
            return [], False
        assigns = [pair for pair in ctx.defs.get(node.id, ()) if pair[0] <= use_line]
        if assigns:
            def_line, def_expr = max(assigns, key=lambda p: p[0])
            if node.id in ctx.guards and ctx.guards[node.id] < use_line:
                return [], True
            prop_step = f"{ctx.file_path}:{def_line} (propagator: {node.id})"
            return _py_resolve_expr(
                def_expr,
                ctx,
                use_line=def_line,
                visited=visited | {node.id},
                trail=(prop_step, *trail),
                in_where=in_where,
            )

        if ctx.param_bindings and node.id in ctx.param_bindings:
            arg_expr, caller_ctx, call_line = ctx.param_bindings[node.id]
            return _py_resolve_expr(
                arg_expr,
                caller_ctx,
                use_line=call_line,
                visited=frozenset(),
                trail=trail,
                in_where=in_where,
            )

        # Direct FastAPI/Flask route handler parameter source.
        if ctx.handler_param_sources and node.id in ctx.handler_param_sources:
            src = ctx.handler_param_sources[node.id]
            src_step = f"{ctx.file_path}:{src.source_line} (source: {src.accessor_snippet})"
            return [
                src.model_copy(
                    update={"source_file": ctx.file_path, "propagation_steps": (src_step, *trail)}
                )
            ], False

        # Bounded multi-hop intra-file, same-class, & cross-file helper parameter tracing.
        if (
            ctx.mod is not None
            and isinstance(ctx.enclosing_fn, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            encl_cls = _py_find_enclosing_class(ctx.mod, ctx.enclosing_fn)
            raw_fn_params = [a.arg for a in ctx.enclosing_fn.args.args]
            is_method = encl_cls is not None and bool(raw_fn_params) and raw_fn_params[0] in {
                "self",
                "cls",
            }
            eff_pos_params = raw_fn_params[1:] if is_method else raw_fn_params
            kw_params = [a.arg for a in ctx.enclosing_fn.args.kwonlyargs]
            if node.id in eff_pos_params or node.id in kw_params:
                param_idx = eff_pos_params.index(node.id) if node.id in eff_pos_params else None
                helper_name = ctx.enclosing_fn.name
                h_start = ctx.enclosing_fn.lineno
                h_end = getattr(ctx.enclosing_fn, "end_lineno", h_start)
                hop_state = ctx.hop_state or TaintHopState()
                next_depth = ctx.helper_depth + 1
                hop_found: list[ResolvedTaintInput] = []
                hop_san = False
                same_file_calls = 0
                same_file_instances = (
                    _py_collect_class_instance_vars(ctx.mod, {encl_cls.name})
                    if encl_cls is not None
                    else set()
                )
                for candidate in ast.walk(ctx.mod):
                    if same_file_calls >= ctx.budget.max_call_sites_per_hop:
                        break
                    if not isinstance(candidate, ast.Call):
                        continue
                    c_line = getattr(candidate, "lineno", 0)
                    if h_start <= c_line <= h_end:
                        continue
                    direct_match = (
                        isinstance(candidate.func, ast.Name) and candidate.func.id == helper_name
                    )
                    method_match = False
                    if (
                        is_method
                        and isinstance(candidate.func, ast.Attribute)
                        and candidate.func.attr == helper_name
                    ):
                        val = candidate.func.value
                        if (
                            isinstance(val, ast.Name)
                            and val.id
                            in ({"self", "cls", encl_cls.name} | same_file_instances)
                        ) or (
                            isinstance(val, ast.Call)
                            and isinstance(val.func, ast.Name)
                            and encl_cls is not None
                            and val.func.id == encl_cls.name
                        ):
                            method_match = True
                    if not (direct_match or method_match):
                        continue
                    arg_expr = None
                    for kw in candidate.keywords:
                        if kw.arg == node.id:
                            arg_expr = kw.value
                            break
                    if (
                        arg_expr is None
                        and param_idx is not None
                        and param_idx < len(candidate.args)
                    ):
                        arg_expr = candidate.args[param_idx]
                    if arg_expr is None:
                        continue
                    caller_fn = _py_find_enclosing_fn(ctx.mod, c_line)
                    caller_fn_name = getattr(caller_fn, "name", f"line_{c_line}")
                    frame_key = (ctx.file_path, caller_fn_name, f"call:{helper_name}:{node.id}")
                    if frame_key in ctx.visited_frames:
                        continue
                    if not hop_state.try_consume_hop(next_depth, ctx.budget):
                        break
                    same_file_calls += 1
                    c_defs, c_guards = _py_collect_active_defs_and_guards(caller_fn, c_line)
                    caller_param_srcs = _py_extract_handler_param_sources(caller_fn, ctx.route_path)
                    hop_step = f"{ctx.file_path}:{c_line} (call_arg: {helper_name}({node.id}))"
                    caller_ctx = replace(
                        ctx,
                        defs=c_defs,
                        guards=c_guards,
                        handler_param_sources=caller_param_srcs,
                        enclosing_fn=caller_fn,
                        helper_depth=next_depth,
                        param_bindings=None,
                        hop_state=hop_state,
                        visited_frames=ctx.visited_frames | {frame_key},
                    )
                    res, san = _py_resolve_expr(
                        arg_expr,
                        caller_ctx,
                        use_line=c_line,
                        visited=frozenset(),
                        trail=(hop_step, *trail),
                        in_where=in_where,
                    )
                    hop_found.extend(res)
                    hop_san = hop_san or san
                if not hop_found and not hop_san and ctx.repo_root is not None:
                    return _py_trace_local_import_callers(
                        ctx,
                        helper_name,
                        node.id,
                        param_idx,
                        trail,
                        in_where,
                        enclosing_class_name=encl_cls.name if encl_cls is not None else None,
                    )
                return hop_found, hop_san and not hop_found

    return [], False


def _py_is_safe_subprocess_call(sink_call: ast.Call) -> bool:
    callee = (
        sink_call.func.attr
        if isinstance(sink_call.func, ast.Attribute)
        else (sink_call.func.id if isinstance(sink_call.func, ast.Name) else "")
    )
    if callee not in _PY_SUBPROCESS_FUNCS or not sink_call.args:
        return False
    shell_true = False
    for kw in sink_call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            shell_true = True
            break
    if shell_true:
        return False
    first = sink_call.args[0]
    return isinstance(first, (ast.List, ast.Tuple)) and bool(first.elts) and _py_is_static_expr(
        first.elts[0]
    )


def _analyze_python_sink(
    content_str: str,
    *,
    file_path: str,
    sink_line: int,
    sink_kind: SinkKind,
    handler_span: tuple[int, int] | None,
    route_path: str | None = None,
    repo_root: Path | None = None,
    max_hop_depth: int = DEFAULT_MAX_HOP_DEPTH,
    ast_cache: RepoAstCache | None = None,
    parsed_mod: ast.Module | None = None,
) -> AstTaintTraceResult:
    lines = content_str.splitlines()
    raw_line = lines[sink_line - 1].strip() if 1 <= sink_line <= len(lines) else None
    if parsed_mod is not None:
        mod = parsed_mod
    else:
        try:
            mod = ast.parse(content_str, filename=file_path)
        except SyntaxError:
            return AstTaintTraceResult(
                file_path=file_path,
                sink_line=sink_line,
                sink_kind=sink_kind,
                sink_code_line=raw_line,
            )

    enclosing_fn = _py_find_enclosing_fn(mod, sink_line)
    eff_start = handler_span[0] if handler_span else getattr(enclosing_fn, "lineno", 1)
    eff_end = (
        handler_span[1] if handler_span else getattr(enclosing_fn, "end_lineno", len(lines) or 1)
    )

    defs, guards = _py_collect_active_defs_and_guards(enclosing_fn, sink_line)
    handler_param_sources = _py_extract_handler_param_sources(enclosing_fn, route_path)

    candidate_names: set[str] = set(handler_param_sources.keys())
    for node in ast.walk(enclosing_fn):
        nl = getattr(node, "lineno", 0)
        if eff_start <= nl <= sink_line and isinstance(node, (ast.Call, ast.Subscript)):
            matched = _py_match_direct_source(node, defs, nl, frozenset())
            if matched is not None:
                candidate_names.add(matched.parameter_name)

    call_cands = [
        node
        for node in ast.walk(enclosing_fn)
        if isinstance(node, ast.Call) and getattr(node, "lineno", 0) == sink_line
    ]
    if not call_cands:
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=eff_start,
            handler_end_line=eff_end,
            sink_code_line=raw_line,
            candidate_input_names_in_handler=tuple(sorted(candidate_names)),
        )

    spec = SINK_TAINT_SPECS.get(sink_kind)

    def _py_call_prio(c: ast.Call) -> int:
        if spec is None:
            return 1
        if isinstance(c.func, ast.Attribute) and c.func.attr in spec.sink_methods:
            return 10
        if isinstance(c.func, ast.Name) and c.func.id in spec.sink_methods:
            return 10
        return 1

    sink_call = max(call_cands, key=_py_call_prio)
    args = list(sink_call.args)
    kw_values = [kw.value for kw in sink_call.keywords]
    all_arg_nodes = [*args, *kw_values]
    if not all_arg_nodes:
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=eff_start,
            handler_end_line=eff_end,
            sink_code_line=raw_line,
            candidate_input_names_in_handler=tuple(sorted(candidate_names)),
        )

    if spec is not None and spec.static_first_arg_safe and args and _py_is_static_expr(args[0]):
        if sink_kind in {SinkKind.SQL_QUERY, SinkKind.ORM_QUERY}:
            reason = (
                "Parameterized SQL query with constant template"
                if len(args) > 1 or sink_call.keywords
                else "Static SQL query constant passed to sink"
            )
            return AstTaintTraceResult(
                file_path=file_path,
                sink_line=sink_line,
                sink_kind=sink_kind,
                handler_start_line=eff_start,
                handler_end_line=eff_end,
                sink_code_line=raw_line,
                has_taint_flow=False,
                is_sanitized_or_parameterized=True,
                sanitization_reason=reason,
                candidate_input_names_in_handler=tuple(sorted(candidate_names)),
            )
        if sink_kind == SinkKind.TEMPLATE_RENDER:
            return AstTaintTraceResult(
                file_path=file_path,
                sink_line=sink_line,
                sink_kind=sink_kind,
                handler_start_line=eff_start,
                handler_end_line=eff_end,
                sink_code_line=raw_line,
                has_taint_flow=False,
                is_sanitized_or_parameterized=True,
                sanitization_reason="Static template literal passed to template render sink",
                candidate_input_names_in_handler=tuple(sorted(candidate_names)),
            )

    if sink_kind == SinkKind.OS_COMMAND and _py_is_safe_subprocess_call(sink_call):
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=eff_start,
            handler_end_line=eff_end,
            sink_code_line=raw_line,
            has_taint_flow=False,
            is_sanitized_or_parameterized=True,
            sanitization_reason="Parameterized subprocess argv list without shell=True",
            candidate_input_names_in_handler=tuple(sorted(candidate_names)),
        )

    if all(_py_is_static_expr(a) for a in all_arg_nodes):
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=eff_start,
            handler_end_line=eff_end,
            sink_code_line=raw_line,
            has_taint_flow=False,
            is_sanitized_or_parameterized=True,
            sanitization_reason="Constant argument passed to sink",
            candidate_input_names_in_handler=tuple(sorted(candidate_names)),
        )

    sink_step = f"{file_path}:{sink_line} (sink: {raw_line or 'sink_call'})"
    budget = TaintHopBudget(max_hop_depth=max(0, max_hop_depth))
    hop_state = TaintHopState()
    eff_cache = ast_cache or (
        RepoAstCache(repo_root, max_files_scanned=budget.max_files_scanned)
        if repo_root is not None
        else None
    )
    ctx = _PyTraceContext(
        file_path=file_path,
        defs=defs,
        guards=guards,
        sink_kind=sink_kind,
        handler_param_sources=handler_param_sources,
        mod=mod,
        enclosing_fn=enclosing_fn,
        route_path=route_path,
        helper_depth=0,
        repo_root=repo_root,
        budget=budget,
        hop_state=hop_state,
        ast_cache=eff_cache,
    )
    all_resolved: list[ResolvedTaintInput] = []
    any_sanitized = False
    for arg in all_arg_nodes:
        found, san = _py_resolve_expr(
            arg,
            ctx,
            use_line=sink_line,
            visited=frozenset(),
            trail=(sink_step,),
        )
        all_resolved.extend(found)
        any_sanitized = any_sanitized or san

    unique_resolved = deduplicate_resolved_inputs(all_resolved)

    if not unique_resolved and any_sanitized:
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=eff_start,
            handler_end_line=eff_end,
            sink_code_line=raw_line,
            has_taint_flow=False,
            is_sanitized_or_parameterized=True,
            sanitization_reason="Pre-sink sanitizer, numeric coercion, or strict regex guard",
            candidate_input_names_in_handler=tuple(sorted(candidate_names)),
            hop_count=hop_state.max_depth_reached,
            hop_budget_exhausted=hop_state.budget_exhausted,
        )

    steps = list(unique_resolved[0].propagation_steps) if unique_resolved else []
    return AstTaintTraceResult(
        file_path=file_path,
        sink_line=sink_line,
        sink_kind=sink_kind,
        handler_start_line=eff_start,
        handler_end_line=eff_end,
        sink_code_line=raw_line,
        has_taint_flow=bool(unique_resolved),
        resolved_sources=unique_resolved,
        dataflow_steps=tuple(steps),
        candidate_input_names_in_handler=tuple(sorted(candidate_names)),
        hop_count=hop_state.max_depth_reached,
        hop_budget_exhausted=hop_state.budget_exhausted,
    )


def trace_intraprocedural_sink_taint(
    repo_root: str | Path,
    *,
    file_path: str,
    sink_line: int,
    sink_kind: SinkKind,
    handler_span: tuple[int, int] | None = None,
    route_path: str | None = None,
    max_hop_depth: int = DEFAULT_MAX_HOP_DEPTH,
    ast_cache: RepoAstCache | None = None,
) -> AstTaintTraceResult:
    """Run bounded multi-hop AST backward slicing for a JS/TS or Python sink."""
    raw_norm = file_path.replace("\\", "/").strip()
    while raw_norm.startswith("./"):
        raw_norm = raw_norm[2:]
    norm_file_path = posixpath.normpath(raw_norm)
    if (
        not raw_norm
        or raw_norm.startswith("/")
        or norm_file_path.startswith("..")
        or norm_file_path.startswith("/")
    ):
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
        )
    resolved = _resolve_repo_file(repo_root, norm_file_path)
    if resolved is None:
        return AstTaintTraceResult(
            file_path=norm_file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
        )

    root_resolved = Path(repo_root).resolve()
    eff_cache = ast_cache if ast_cache is not None else RepoAstCache(root_resolved)
    suffix = resolved.suffix.lower()
    if suffix in _JS_SUFFIXES or suffix in _TS_SUFFIXES:
        loaded_js = eff_cache.get_js_ts_tree(norm_file_path)
        if loaded_js is None:
            return AstTaintTraceResult(
                file_path=norm_file_path,
                sink_line=sink_line,
                sink_kind=sink_kind,
            )
        content_bytes, _decoded, parsed_tree = loaded_js
        return _analyze_js_ts_sink(
            content_bytes,
            file_path=norm_file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            is_ts=suffix in _TS_SUFFIXES,
            handler_span=handler_span,
            route_path=route_path,
            repo_root=root_resolved,
            max_hop_depth=max_hop_depth,
            ast_cache=eff_cache,
            parsed_tree=parsed_tree,
        )

    if suffix == ".py":
        loaded_py = eff_cache.get_python_module(norm_file_path)
        if loaded_py is None:
            return AstTaintTraceResult(
                file_path=norm_file_path,
                sink_line=sink_line,
                sink_kind=sink_kind,
            )
        content_str, parsed_mod = loaded_py
        return _analyze_python_sink(
            content_str,
            file_path=norm_file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_span=handler_span,
            route_path=route_path,
            repo_root=root_resolved,
            max_hop_depth=max_hop_depth,
            ast_cache=eff_cache,
            parsed_mod=parsed_mod,
        )

    return AstTaintTraceResult(
        file_path=file_path,
        sink_line=sink_line,
        sink_kind=sink_kind,
    )


__all__ = ["trace_intraprocedural_sink_taint"]
