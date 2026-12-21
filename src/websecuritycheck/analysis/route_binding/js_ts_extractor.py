"""JavaScript / TypeScript Tree-sitter route handler extractor."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from websecuritycheck.analysis.ast_taint.js_ts_ast_utils import (
    get_ts_parser,
    iter_ts_nodes,
    ts_string_literal,
)

from .models import (
    METHOD_CLOUDFLARE_WORKER,
    METHOD_DIGEST_CLOUDFLARE_WORKER,
    METHOD_DIGEST_JS_ROUTER,
    METHOD_JS_ROUTER,
    ExtractedRawRoute,
    FileRouteExtraction,
    RouterMount,
    apply_local_router_mounts,
    join_route_prefix,
)

_HTTP_METHODS = frozenset({b"get", b"post", b"put", b"delete", b"patch", b"options", b"head"})
_ROUTER_METHODS = _HTTP_METHODS | frozenset({b"all"})
_HANDLER_WRAPPER_HINTS = ("async", "catch", "wrap", "guard", "try")
_IGNORE_OBJS = frozenset(
    {
        "url",
        "searchparams",
        "formdata",
        "headers",
        "request",
        "req",
        "map",
        "params",
        "data",
        "promise",
    }
)


def _extract_js_ts_module(
    file_path: Path, rel_path_str: str, content_bytes: bytes, is_ts: bool = False
) -> FileRouteExtraction:
    """Parse JavaScript/TypeScript with Tree-sitter and extract routes, mounts, and functions."""
    try:
        parser = get_ts_parser(is_ts)
    except ImportError:
        return FileRouteExtraction(limitations=("Tree-sitter dependencies unavailable",))

    tree = parser.parse(content_bytes)

    if tree.root_node.has_error:
        return FileRouteExtraction(warnings=(f"AST_SYNTAX_WARNING:{rel_path_str}",))

    # Collect all named AST nodes iteratively to prevent deep recursion issues.
    all_nodes: list[Any] = list(iter_ts_nodes(tree.root_node))

    def _node_bytes(n: Any) -> bytes:
        return content_bytes[n.start_byte : n.end_byte]

    def _node_text(n: Any) -> str:
        return _node_bytes(n).decode("utf-8", errors="replace")

    def _node_lines(n: Any) -> tuple[int, int]:
        sb: int = n.start_byte
        eb: int = n.end_byte
        return (
            content_bytes.count(b"\n", 0, sb) + 1,
            content_bytes.count(b"\n", 0, eb) + 1,
        )

    routes: list[ExtractedRawRoute] = []
    mounts: list[RouterMount] = []
    warnings: list[str] = []

    # 0. Collect same-file function spans, imports, and Hono .basePath() prefixes.
    fn_spans: dict[str, tuple[int, int]] = {}
    imports: dict[str, tuple[str, str | None]] = {}
    local_prefixes: dict[str, str] = {}
    export_aliases: list[tuple[str, str]] = []

    for node in all_nodes:
        if node.type == "function_declaration":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                fn_spans[_node_text(name_node)] = _node_lines(node)
        elif node.type == "export_statement":
            is_default = any(c.type == "default" for c in node.children)
            if is_default:
                for child in node.named_children:
                    if child.type in {
                        "function_declaration",
                        "function_expression",
                        "arrow_function",
                    }:
                        span = _node_lines(child)
                        fn_spans["default"] = span
                        fn_name = child.child_by_field_name("name")
                        if fn_name is not None:
                            fn_spans[_node_text(fn_name)] = span
                        break
                    if child.type == "identifier":
                        export_aliases.append(("default", _node_text(child)))
                        break
            else:
                for child in node.named_children:
                    if child.type == "export_clause":
                        for spec_node in child.named_children:
                            if spec_node.type == "export_specifier":
                                orig = spec_node.child_by_field_name("name")
                                alias = spec_node.child_by_field_name("alias")
                                if orig is not None and alias is not None:
                                    export_aliases.append((_node_text(alias), _node_text(orig)))
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and right is not None and left.type == "member_expression":
                l_obj = left.child_by_field_name("object")
                l_prop = left.child_by_field_name("property")
                export_key: str | None = None
                if l_obj is not None and l_prop is not None:
                    l_obj_b = _node_bytes(l_obj)
                    l_prop_s = _node_text(l_prop)
                    if l_obj_b == b"module" and l_prop_s == "exports":
                        export_key = "default"
                    elif l_obj_b in {b"exports", b"module.exports"}:
                        export_key = l_prop_s
                if export_key is not None:
                    if right.type in {"arrow_function", "function_expression"}:
                        span = _node_lines(right)
                        fn_spans[export_key] = span
                        fn_name = right.child_by_field_name("name")
                        if fn_name is not None:
                            fn_spans[_node_text(fn_name)] = span
                    elif right.type == "identifier":
                        export_aliases.append((export_key, _node_text(right)))
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node is None or val_node is None:
                continue
            if name_node.type == "identifier" and val_node.type in {
                "arrow_function",
                "function_expression",
            }:
                fn_spans[_node_text(name_node)] = _node_lines(val_node)
            elif val_node.type == "call_expression":
                vfn = val_node.child_by_field_name("function")
                vargs = val_node.child_by_field_name("arguments")
                if vfn is not None and vargs is not None and vargs.named_children:
                    # CommonJS: const r = require("./routes/users")
                    if (
                        vfn.type == "identifier"
                        and _node_bytes(vfn) == b"require"
                        and vargs.named_children[0].type == "string"
                    ):
                        spec = ts_string_literal(vargs.named_children[0], content_bytes)
                        if spec is not None:
                            if name_node.type == "identifier":
                                imports[_node_text(name_node)] = (spec, None)
                            elif name_node.type == "object_pattern":
                                for child in name_node.named_children:
                                    if child.type == "shorthand_property_identifier_pattern":
                                        sym = _node_text(child)
                                        imports[sym] = (spec, sym)
                                    elif child.type == "pair_pattern":
                                        k_n = child.child_by_field_name("key")
                                        v_n = child.child_by_field_name("value")
                                        if k_n is not None and v_n is not None:
                                            imports[_node_text(v_n)] = (spec, _node_text(k_n))
                    # Hono: const api = app.basePath("/api/v1")
                    elif (
                        name_node.type == "identifier"
                        and vfn.type == "member_expression"
                        and vargs.named_children[0].type == "string"
                    ):
                        vprop = vfn.child_by_field_name("property")
                        if vprop is not None and _node_bytes(vprop) == b"basePath":
                            p_val = ts_string_literal(vargs.named_children[0], content_bytes) or ""
                            if p_val.startswith("/"):
                                local_prefixes[_node_text(name_node)] = p_val
        elif node.type == "import_statement":
            src_node = node.child_by_field_name("source")
            if src_node is None or src_node.type != "string":
                continue
            spec = ts_string_literal(src_node, content_bytes)
            if spec is None:
                continue
            for child in node.named_children:
                if child.type != "import_clause":
                    continue
                for ic in child.named_children:
                    if ic.type == "identifier":
                        imports[_node_text(ic)] = (spec, None)
                    elif ic.type == "namespace_import":
                        for ns_child in ic.named_children:
                            if ns_child.type == "identifier":
                                imports[_node_text(ns_child)] = (spec, None)
                    elif ic.type == "named_imports":
                        for spec_node in ic.named_children:
                            if spec_node.type == "import_specifier":
                                orig = spec_node.child_by_field_name("name")
                                alias = spec_node.child_by_field_name("alias")
                                if orig is not None:
                                    local = (
                                        _node_text(alias)
                                        if alias is not None
                                        else _node_text(orig)
                                    )
                                    imports[local] = (spec, _node_text(orig))

    for export_key, target_name in export_aliases:
        if target_name in fn_spans and export_key not in fn_spans:
            fn_spans[export_key] = fn_spans[target_name]

    # 1. Map regex variable declarations: const userMatch = path.match(/^\/api\/users\/([^/]+)$/)
    regex_vars: dict[str, str] = {}
    for node in all_nodes:
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if name_node and val_node and val_node.type == "call_expression":
                fn = val_node.child_by_field_name("function")
                args = val_node.child_by_field_name("arguments")
                if fn and args and fn.type == "member_expression":
                    prop = fn.child_by_field_name("property")
                    if prop and _node_bytes(prop) == b"match":
                        for a in args.named_children:
                            if a.type == "regex":
                                regex_vars[_node_text(name_node)] = _node_text(a)

    # 2. Extract Cloudflare Worker fetch routes.
    for node in all_nodes:
        if node.type != "if_statement":
            continue

        cond = node.child_by_field_name("condition")
        consequence = node.child_by_field_name("consequence")
        if not cond or not consequence:
            continue

        while cond and cond.type == "parenthesized_expression":
            cond = cond.named_children[0] if cond.named_children else None
        if not cond:
            continue

        path_literal: str | None = None
        extracted_methods: set[str] = set()

        sub_conds = []
        if cond.type == "binary_expression":
            op = cond.child_by_field_name("operator") or cond.child(1)
            if op and _node_bytes(op) in (b"&&", b"||"):
                sub_conds = [cond.child_by_field_name("left"), cond.child_by_field_name("right")]
            else:
                sub_conds = [cond]
        else:
            sub_conds = [cond]

        for sc in sub_conds:
            if not sc:
                continue
            while sc.type == "parenthesized_expression":
                sc = sc.named_children[0] if sc.named_children else None
                if not sc:
                    break
            if not sc:
                continue
            if sc.type == "binary_expression":
                left = sc.child_by_field_name("left")
                op = sc.child_by_field_name("operator") or sc.child(1)
                right = sc.child_by_field_name("right")
                if op and _node_bytes(op) in (b"===", b"=="):
                    left_b = _node_bytes(left) if left else b""
                    right_b = _node_bytes(right) if right else b""
                    if left and left_b in (b"path", b"url.pathname", b"pathname"):
                        if right and right.type == "string":
                            path_literal = ts_string_literal(right, content_bytes)
                    elif (
                        right
                        and right_b in (b"path", b"url.pathname", b"pathname")
                        and left
                        and left.type == "string"
                    ):
                        path_literal = ts_string_literal(left, content_bytes)
                    elif (
                        left
                        and left_b in (b"method", b"request.method")
                        and right
                        and right.type == "string"
                    ):
                        m_lit = ts_string_literal(right, content_bytes)
                        if m_lit:
                            extracted_methods.add(m_lit.upper())
                    elif (
                        right
                        and right_b in (b"method", b"request.method")
                        and left
                        and left.type == "string"
                    ):
                        m_lit = ts_string_literal(left, content_bytes)
                        if m_lit:
                            extracted_methods.add(m_lit.upper())

        if not path_literal and cond.type == "identifier":
            var_name = _node_text(cond)
            if var_name in regex_vars:
                raw_regex = regex_vars[var_name]
                m = re.match(r"^/\^(.+)\$/[a-z]*$", raw_regex)
                if m:
                    pattern = m.group(1).replace(r"\/", "/")
                    normalized = re.sub(r"\([^)]+\)", "{param}", pattern)
                    path_literal = normalized
                else:
                    warnings.append(f"UNSUPPORTED_DYNAMIC_ROUTE_REGEX:{raw_regex}")

        if path_literal:
            start_l, end_l = _node_lines(node)
            candidate_stmts = (
                consequence.named_children
                if consequence.type == "statement_block"
                else [consequence]
            )
            for cn in candidate_stmts:
                if cn.type == "if_statement":
                    inner_cond = cn.child_by_field_name("condition")
                    while inner_cond and inner_cond.type == "parenthesized_expression":
                        inner_cond = (
                            inner_cond.named_children[0] if inner_cond.named_children else None
                        )
                    if inner_cond and inner_cond.type == "binary_expression":
                        m_left = inner_cond.child_by_field_name("left")
                        m_op = inner_cond.child_by_field_name("operator") or inner_cond.child(1)
                        m_right = inner_cond.child_by_field_name("right")
                        m_op_b = _node_bytes(m_op) if m_op else b""
                        m_left_b = _node_bytes(m_left) if m_left else b""
                        is_method_op = m_op_b in (b"!==", b"!=", b"===", b"==")
                        is_method_left = m_left_b in (b"method", b"request.method")
                        if is_method_op and is_method_left and m_right and m_right.type == "string":
                            m_lit = ts_string_literal(m_right, content_bytes)
                            if m_lit:
                                extracted_methods.add(m_lit.upper())

            routes.append(
                ExtractedRawRoute(
                    path_template=path_literal,
                    methods=tuple(sorted(extracted_methods)),
                    file_path=rel_path_str,
                    start_line=start_l,
                    end_line=end_l,
                    extraction_method=METHOD_CLOUDFLARE_WORKER,
                    extraction_method_digest=METHOD_DIGEST_CLOUDFLARE_WORKER,
                )
            )

    def _unwrap_route_chain(obj_node: Any) -> tuple[str | None, str] | None:
        """Return (router_var, path) when `obj_node` is rooted at `<router>.route('/path')`."""
        curr = obj_node
        depth = 0
        while curr is not None and curr.type == "call_expression" and depth < 12:
            depth += 1
            c_fn = curr.child_by_field_name("function")
            c_args = curr.child_by_field_name("arguments")
            if c_fn is None or c_fn.type != "member_expression" or c_args is None:
                return None
            c_prop = c_fn.child_by_field_name("property")
            c_obj = c_fn.child_by_field_name("object")
            c_prop_b = _node_bytes(c_prop).lower() if c_prop is not None else b""
            if c_prop_b == b"route":
                if c_args.named_children and c_args.named_children[0].type == "string":
                    p_lit = ts_string_literal(c_args.named_children[0], content_bytes) or ""
                    if p_lit.startswith("/"):
                        r_var = (
                            _node_text(c_obj)
                            if c_obj is not None and c_obj.type == "identifier"
                            else None
                        )
                        return r_var, p_lit
                return None
            if c_prop_b in _ROUTER_METHODS:
                curr = c_obj
                continue
            return None
        return None

    def _resolve_handler_ref(
        call_node: Any, ref_node: Any | None
    ) -> tuple[int, int, str | None, str | None] | None:
        if ref_node is None:
            return None
        if ref_node.type == "identifier":
            h_name = _node_text(ref_node)
            if h_name in fn_spans:
                sl, el = fn_spans[h_name]
                return sl, el, None, None
            if h_name in imports:
                spec, sym = imports[h_name]
                sl, el = _node_lines(call_node)
                return sl, el, spec, sym or "default"
            return None
        if ref_node.type == "member_expression":
            m_obj = ref_node.child_by_field_name("object")
            m_prop = ref_node.child_by_field_name("property")
            if m_obj is not None and m_obj.type == "identifier" and m_prop is not None:
                obj_name = _node_text(m_obj)
                prop_name = _node_text(m_prop)
                if obj_name in imports:
                    spec, _sym = imports[obj_name]
                    sl, el = _node_lines(call_node)
                    return sl, el, spec, prop_name
            return None
        return None

    def _callee_leaf_name(callee: Any | None) -> str:
        if callee is None:
            return ""
        if callee.type == "identifier":
            return _node_text(callee)
        if callee.type == "member_expression":
            prop = callee.child_by_field_name("property")
            if prop is not None:
                return _node_text(prop)
        return ""

    def _resolve_handler_span(
        call_node: Any, handler_arg: Any | None, _depth: int = 0
    ) -> tuple[int, int, str | None, str | None]:
        if handler_arg is None or _depth > 4:
            return (*_node_lines(call_node), None, None)
        if handler_arg.type in {"identifier", "member_expression"}:
            resolved = _resolve_handler_ref(call_node, handler_arg)
            if resolved is not None:
                return resolved
        elif handler_arg.type == "call_expression":
            callee = handler_arg.child_by_field_name("function")
            h_args = handler_arg.child_by_field_name("arguments")
            if h_args is not None and len(h_args.named_children) == 1:
                inner = h_args.named_children[0]
                if inner.type in {"arrow_function", "function_expression"}:
                    return (*_node_lines(inner), None, None)
                leaf_lower = _callee_leaf_name(callee).lower()
                if any(hint in leaf_lower for hint in _HANDLER_WRAPPER_HINTS):
                    inner_resolved = _resolve_handler_span(call_node, inner, _depth + 1)
                    if inner_resolved[2] is not None or inner_resolved[:2] != _node_lines(
                        call_node
                    ):
                        return inner_resolved
            resolved = _resolve_handler_ref(call_node, callee)
            if resolved is not None:
                return resolved
        elif handler_arg.type in {"arrow_function", "function_expression"}:
            return (*_node_lines(handler_arg), None, None)
        return (*_node_lines(call_node), None, None)

    # 3. Extract Express / Hono router calls, chained `.route()`, and `.use()` mounts.
    for node in all_nodes:
        if node.type != "call_expression":
            continue
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        if not fn or not args or fn.type != "member_expression":
            continue
        prop = fn.child_by_field_name("property")
        prop_b = _node_bytes(prop).lower() if prop else b""
        obj = fn.child_by_field_name("object")
        obj_text = _node_text(obj).lower() if obj else ""

        # 3a. Router prefix mount: app.use("/api/v1", [mw...,] usersRouter)
        if prop_b == b"use":
            if (
                args.named_children
                and len(args.named_children) >= 2
                and args.named_children[0].type == "string"
            ):
                prefix = ts_string_literal(args.named_children[0], content_bytes) or ""
                if not prefix.startswith("/"):
                    continue
                for arg_node in args.named_children[1:]:
                    # Unwrap factory call: `appRouter()` or `require('./routes/app')()`
                    unwrapped = arg_node
                    if unwrapped.type == "call_expression":
                        inner_fn = unwrapped.child_by_field_name("function")
                        if inner_fn is not None and (
                            (inner_fn.type == "identifier"
                            and _node_text(inner_fn) != "require")
                            or inner_fn.type == "call_expression"
                        ):
                            unwrapped = inner_fn

                    if unwrapped.type == "call_expression":
                        req_fn = unwrapped.child_by_field_name("function")
                        req_args = unwrapped.child_by_field_name("arguments")
                        if (
                            req_fn is not None
                            and req_fn.type == "identifier"
                            and _node_text(req_fn) == "require"
                            and req_args is not None
                            and req_args.named_children
                            and req_args.named_children[0].type == "string"
                        ):
                            spec = (
                                ts_string_literal(req_args.named_children[0], content_bytes)
                                or ""
                            )
                            if spec:
                                mounts.append(
                                    RouterMount(
                                        prefix=prefix,
                                        source_file=rel_path_str,
                                        import_specifier=spec,
                                        imported_symbol=None,
                                        language="js",
                                    )
                                )
                            continue

                    if unwrapped.type == "identifier":
                        target_name = _node_text(unwrapped)
                        if target_name in imports:
                            spec, sym = imports[target_name]
                            mounts.append(
                                RouterMount(
                                    prefix=prefix,
                                    source_file=rel_path_str,
                                    import_specifier=spec,
                                    imported_symbol=sym,
                                    language="js",
                                )
                            )
                        else:
                            mounts.append(
                                RouterMount(
                                    prefix=prefix,
                                    source_file=rel_path_str,
                                    target_var=target_name,
                                    language="js",
                                )
                            )
            continue

        if prop_b not in _ROUTER_METHODS:
            continue

        methods_tuple: tuple[str, ...] = (
            () if prop_b == b"all" else (prop_b.decode("utf-8").upper(),)
        )

        # 3b. Chained router.route("/items").get(fn1).post(fn2)
        chained = _unwrap_route_chain(obj)
        if chained is not None:
            r_var, raw_path = chained
            full_path = (
                join_route_prefix(local_prefixes[r_var], raw_path)
                if r_var and r_var in local_prefixes
                else raw_path
            )
            handler_arg = args.named_children[-1] if args.named_children else None
            start_l, end_l, v_mod, v_sym = _resolve_handler_span(node, handler_arg)
            routes.append(
                ExtractedRawRoute(
                    path_template=full_path,
                    methods=methods_tuple,
                    file_path=rel_path_str,
                    start_line=start_l,
                    end_line=end_l,
                    extraction_method=METHOD_JS_ROUTER,
                    extraction_method_digest=METHOD_DIGEST_JS_ROUTER,
                    router_var=r_var,
                    view_module_spec=v_mod,
                    view_symbol=v_sym,
                )
            )
            continue

        # 3c. Standard app.get("/path", [mw...,] handler)
        if any(ig in obj_text for ig in _IGNORE_OBJS):
            continue
        if args.named_children and args.named_children[0].type == "string":
            p_lit = ts_string_literal(args.named_children[0], content_bytes) or ""
            if not p_lit.startswith("/"):
                continue
            r_var = _node_text(obj) if obj is not None and obj.type == "identifier" else None
            full_path = (
                join_route_prefix(local_prefixes[r_var], p_lit)
                if r_var and r_var in local_prefixes
                else p_lit
            )
            handler_arg = args.named_children[-1] if len(args.named_children) >= 2 else None
            if handler_arg is not None and handler_arg.type in {
                "identifier",
                "member_expression",
                "call_expression",
            }:
                start_l, end_l, v_mod, v_sym = _resolve_handler_span(node, handler_arg)
            else:
                start_l, end_l = _node_lines(node)
                v_mod, v_sym = None, None
            routes.append(
                ExtractedRawRoute(
                    path_template=full_path,
                    methods=methods_tuple,
                    file_path=rel_path_str,
                    start_line=start_l,
                    end_line=end_l,
                    extraction_method=METHOD_JS_ROUTER,
                    extraction_method_digest=METHOD_DIGEST_JS_ROUTER,
                    router_var=r_var,
                    view_module_spec=v_mod,
                    view_symbol=v_sym,
                )
            )

    fn_span_tuples = tuple(sorted((name, sl, el) for name, (sl, el) in fn_spans.items()))
    return FileRouteExtraction(
        routes=tuple(routes),
        mounts=tuple(mounts),
        function_spans=fn_span_tuples,
        warnings=tuple(warnings),
    )


def _extract_js_ts_routes(
    file_path: Path, rel_path_str: str, content_bytes: bytes, is_ts: bool = False
) -> tuple[list[ExtractedRawRoute], list[str], list[str]]:
    """Parse JavaScript/TypeScript with Tree-sitter and extract route candidates."""
    extracted = _extract_js_ts_module(file_path, rel_path_str, content_bytes, is_ts=is_ts)
    routes = apply_local_router_mounts(extracted.routes, extracted.mounts)
    return routes, list(extracted.limitations), list(extracted.warnings)


__all__ = ["_extract_js_ts_module", "_extract_js_ts_routes"]
