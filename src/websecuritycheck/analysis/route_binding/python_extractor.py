"""Python standard-library AST route decorator & Django URL extractor."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from .models import (
    METHOD_DIGEST_PY_DECORATOR,
    METHOD_DIGEST_PY_DJANGO_URL,
    METHOD_PY_DECORATOR,
    METHOD_PY_DJANGO_URL,
    ExtractedRawRoute,
    FileRouteExtraction,
    RouterMount,
    apply_local_router_mounts,
    join_route_prefix,
)

_PY_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})
_DJANGO_CONVERTER_RE = re.compile(r"<(?:[A-Za-z0-9_-]+:)?([A-Za-z0-9_-]+)>")
_DJANGO_NAMED_REGEX_RE = re.compile(r"\(\?P<([A-Za-z0-9_-]+)>[^)]+\)")


def _normalize_django_route(raw_path: str, *, is_regex: bool) -> str:
    text = raw_path.strip()
    if is_regex:
        text = text.removeprefix("^").removesuffix("$")
        text = _DJANGO_NAMED_REGEX_RE.sub(r"{\1}", text)
    text = _DJANGO_CONVERTER_RE.sub(r"{\1}", text)
    return join_route_prefix("", text)


def _str_const(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kw_str(call: ast.Call, kw_name: str) -> str | None:
    for kw in call.keywords:
        if kw.arg == kw_name:
            return _str_const(kw.value)
    return None


def _extract_python_module(
    file_path: Path, rel_path_str: str, content_str: str
) -> FileRouteExtraction:
    """Parse Python AST and extract Flask/FastAPI decorators, Django URLs, and router mounts."""
    try:
        mod = ast.parse(content_str, filename=str(file_path))
    except SyntaxError as exc:
        return FileRouteExtraction(warnings=(f"AST_SYNTAX_WARNING:{rel_path_str}:{exc.lineno}",))

    routes: list[ExtractedRawRoute] = []
    mounts: list[RouterMount] = []

    # 1. Collect top-level function spans, imports, wildcard imports, and local router prefixes.
    fn_spans: dict[str, tuple[int, int]] = {}
    imports: dict[str, tuple[str, str | None]] = {}
    wildcard_modules: list[str] = []
    local_prefixes: dict[str, str] = {}

    for stmt in mod.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_spans[stmt.name] = (int(stmt.lineno), int(getattr(stmt, "end_lineno", stmt.lineno)))
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                local = alias.asname or alias.name.split(".")[0]
                imports[local] = (alias.name, None)
        elif isinstance(stmt, ast.ImportFrom):
            prefix_dots = "." * (stmt.level or 0)
            base_mod = f"{prefix_dots}{stmt.module or ''}"
            for alias in stmt.names:
                if alias.name == "*":
                    if base_mod:
                        wildcard_modules.append(base_mod)
                    continue
                local = alias.asname or alias.name
                # `from . import views` -> module is `.views`, symbol is None
                if stmt.module is None and stmt.level:
                    imports[local] = (f"{prefix_dots}{alias.name}", None)
                else:
                    imports[local] = (base_mod, alias.name)
        elif isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            callee = (
                call.func.attr
                if isinstance(call.func, ast.Attribute)
                else (call.func.id if isinstance(call.func, ast.Name) else "")
            )
            prefix_val: str | None = None
            if callee == "APIRouter":
                prefix_val = _kw_str(call, "prefix")
            elif callee == "Blueprint":
                prefix_val = _kw_str(call, "url_prefix")
            if prefix_val:
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        local_prefixes[tgt.id] = prefix_val

    # 2. Extract Flask / FastAPI decorated routes.
    for item in ast.walk(mod):
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        for dec in item.decorator_list:
            if not isinstance(dec, ast.Call):
                continue

            dec_fn = dec.func
            methods: set[str] = set()
            path_str: str | None = None
            router_var: str | None = None

            if isinstance(dec_fn, ast.Attribute):
                if isinstance(dec_fn.value, ast.Name):
                    router_var = dec_fn.value.id

                # Pattern: @app.route("/path", methods=["GET", "POST"])
                if dec_fn.attr == "route":
                    if dec.args:
                        path_str = _str_const(dec.args[0])
                    for kw in dec.keywords:
                        if kw.arg == "methods" and isinstance(
                            kw.value, (ast.List, ast.Tuple, ast.Set)
                        ):
                            for elt in kw.value.elts:
                                s = _str_const(elt)
                                if s:
                                    methods.add(s.upper())

                # Pattern: @app.get("/path"), @router.post("/path"), etc.
                elif dec_fn.attr.lower() in _PY_HTTP_METHODS and dec.args:
                    path_str = _str_const(dec.args[0])
                    if path_str:
                        methods.add(dec_fn.attr.upper())

            if path_str:
                full_path = (
                    join_route_prefix(local_prefixes[router_var], path_str)
                    if router_var and router_var in local_prefixes
                    else path_str
                )
                start_l = int(item.lineno)
                end_l = int(getattr(item, "end_lineno", item.lineno))
                routes.append(
                    ExtractedRawRoute(
                        path_template=full_path,
                        methods=tuple(sorted(methods)),
                        file_path=rel_path_str,
                        start_line=start_l,
                        end_line=end_l,
                        extraction_method=METHOD_PY_DECORATOR,
                        extraction_method_digest=METHOD_DIGEST_PY_DECORATOR,
                        router_var=router_var,
                    )
                )

    # 3. Extract FastAPI include_router, Flask register_blueprint, and Django path()/re_path().
    for node in ast.walk(mod):
        if not isinstance(node, ast.Call):
            continue

        # 3a. app.include_router(..., prefix=...) & app.register_blueprint(..., url_prefix=...)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {
            "include_router",
            "register_blueprint",
        }:
            if not node.args:
                continue
            kw_name = "prefix" if node.func.attr == "include_router" else "url_prefix"
            prefix = _kw_str(node, kw_name) or ""
            target = node.args[0]
            if isinstance(target, ast.Name):
                if target.id in imports:
                    mod_spec, sym = imports[target.id]
                    mounts.append(
                        RouterMount(
                            prefix=prefix,
                            source_file=rel_path_str,
                            import_specifier=mod_spec,
                            imported_symbol=sym,
                            language="python",
                        )
                    )
                else:
                    mounts.append(
                        RouterMount(
                            prefix=prefix,
                            source_file=rel_path_str,
                            target_var=target.id,
                            language="python",
                        )
                    )
            elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                base_name = target.value.id
                if base_name in imports:
                    mod_spec, sym = imports[base_name]
                    # `from .routers import users` + `users.router` -> module `.routers.users`
                    effective_mod = f"{mod_spec}.{sym}" if sym else mod_spec
                    mounts.append(
                        RouterMount(
                            prefix=prefix,
                            source_file=rel_path_str,
                            import_specifier=effective_mod,
                            imported_symbol=target.attr,
                            language="python",
                        )
                    )
            continue

        # 3b. Django path("items/<int:id>/", view) / re_path(...) / legacy url(...)
        callee_name = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        if callee_name in {"path", "re_path", "url"} and len(node.args) >= 2:
            raw_pattern = _str_const(node.args[0])
            if raw_pattern is None:
                continue
            norm_path = _normalize_django_route(
                raw_pattern, is_regex=(callee_name in {"re_path", "url"})
            )
            view_arg = node.args[1]

            # Django include("app.urls")
            if isinstance(view_arg, ast.Call):
                v_callee = (
                    view_arg.func.id
                    if isinstance(view_arg.func, ast.Name)
                    else (view_arg.func.attr if isinstance(view_arg.func, ast.Attribute) else "")
                )
                if v_callee == "include" and view_arg.args:
                    inc_spec = _str_const(view_arg.args[0])
                    if inc_spec:
                        mounts.append(
                            RouterMount(
                                prefix=norm_path,
                                source_file=rel_path_str,
                                import_specifier=inc_spec,
                                language="python",
                            )
                        )
                        continue

            start_l = int(node.lineno)
            end_l = int(getattr(node, "end_lineno", node.lineno))
            v_mod: str | None = None
            v_sym: str | None = None

            if isinstance(view_arg, ast.Name):
                if view_arg.id in fn_spans:
                    start_l, end_l = fn_spans[view_arg.id]
                elif view_arg.id in imports:
                    v_mod, sym = imports[view_arg.id]
                    v_sym = sym or view_arg.id
                elif wildcard_modules:
                    v_mod = next(
                        (m for m in wildcard_modules if m.casefold().endswith("views")),
                        wildcard_modules[0],
                    )
                    v_sym = view_arg.id
            elif isinstance(view_arg, ast.Attribute) and isinstance(view_arg.value, ast.Name):
                base_name = view_arg.value.id
                if base_name in imports:
                    mod_spec, sym = imports[base_name]
                    v_mod = f"{mod_spec}.{sym}" if sym else mod_spec
                    v_sym = view_arg.attr

            routes.append(
                ExtractedRawRoute(
                    path_template=norm_path,
                    methods=(),
                    file_path=rel_path_str,
                    start_line=start_l,
                    end_line=end_l,
                    extraction_method=METHOD_PY_DJANGO_URL,
                    extraction_method_digest=METHOD_DIGEST_PY_DJANGO_URL,
                    view_module_spec=v_mod,
                    view_symbol=v_sym,
                )
            )

    fn_span_tuples = tuple(sorted((name, sl, el) for name, (sl, el) in fn_spans.items()))
    return FileRouteExtraction(
        routes=tuple(routes),
        mounts=tuple(mounts),
        function_spans=fn_span_tuples,
    )


def infer_django_view_methods(view_source: str) -> tuple[str, ...]:
    """Infer HTTP methods handled by a Django view body."""
    methods: list[str] = ["GET"]
    if any(
        tok in view_source
        for tok in ("request.POST", "request.body", '"POST"', "'POST'", "request.FILES")
    ):
        methods.append("POST")
    for verb in ("PUT", "PATCH", "DELETE"):
        if f'"{verb}"' in view_source or f"'{verb}'" in view_source:
            methods.append(verb)
    return tuple(methods) if len(methods) > 1 else ()


def _extract_python_routes(
    file_path: Path, rel_path_str: str, content_str: str
) -> tuple[list[ExtractedRawRoute], list[str], list[str]]:
    """Parse Python code using standard library ast and extract decorated & Django routes."""
    extracted = _extract_python_module(file_path, rel_path_str, content_str)
    routes = apply_local_router_mounts(extracted.routes, extracted.mounts)
    return routes, list(extracted.limitations), list(extracted.warnings)


__all__ = ["_extract_python_module", "_extract_python_routes"]
