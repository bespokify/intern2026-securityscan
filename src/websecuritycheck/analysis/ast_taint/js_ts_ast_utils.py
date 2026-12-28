"""Tree-sitter JS/TS AST helpers, scope resolution, def-use collection, and sink matching."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from websecuritycheck.domain.analysis_models import SinkKind

from .models import (
    SINK_TAINT_SPECS,
    _regex_guard_is_strict,
)


@dataclass(frozen=True)
class _JsDefEntry:
    line: int
    var_name: str
    expr_node: Any
    prop_path: tuple[str, ...] = ()
    array_index: int | None = None
    is_param: bool = False


@lru_cache(maxsize=2)
def get_ts_parser(is_ts: bool) -> Any:
    """Return a cached Tree-sitter `Parser` for JavaScript (`False`) or TypeScript (`True`)."""
    import tree_sitter_javascript as tsjs
    import tree_sitter_typescript as tsts
    from tree_sitter import Language, Parser

    lang_fn = tsts.language_typescript() if is_ts else tsjs.language()
    return Parser(Language(lang_fn))


def iter_ts_nodes(root: Any) -> Iterator[Any]:
    """Yield all named Tree-sitter nodes in iterative pre-order."""
    stack = [root]
    while stack:
        curr = stack.pop()
        yield curr
        stack.extend(reversed(curr.named_children))


def _js_parse(content_bytes: bytes, is_ts: bool) -> Any | None:
    try:
        parser = get_ts_parser(is_ts)
    except ImportError:
        return None
    return parser.parse(content_bytes)


def _js_text(node: Any, content_bytes: bytes) -> str:
    return content_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _js_lines(node: Any, content_bytes: bytes) -> tuple[int, int]:
    return (
        content_bytes.count(b"\n", 0, node.start_byte) + 1,
        content_bytes.count(b"\n", 0, node.end_byte) + 1,
    )


def _js_unwrap_parens(node: Any) -> Any:
    curr = node
    while curr is not None and curr.type in {
        "parenthesized_expression",
        "await_expression",
        "as_expression",
        "non_null_expression",
    }:
        children = curr.named_children
        curr = children[0] if children else None
    return curr


def _js_unwrap_parens_only(node: Any) -> Any:
    curr = node
    while curr is not None and curr.type == "parenthesized_expression":
        children = curr.named_children
        curr = children[0] if children else None
    return curr


def ts_string_literal(node: Any, source_bytes: bytes) -> str | None:
    """Return string value for a static JS/TS string or template literal (no `${...}`)."""
    unwrapped = _js_unwrap_parens(node)
    if unwrapped is None:
        return None
    if unwrapped.type == "string":
        raw = _js_text(unwrapped, source_bytes)
        if len(raw) >= 2 and raw[0] in ("'", '"') and raw[-1] == raw[0]:
            return raw[1:-1]
        return None
    if unwrapped.type == "template_string":
        if any(c.type == "template_substitution" for c in unwrapped.named_children):
            return None
        raw = _js_text(unwrapped, source_bytes)
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
            return raw[1:-1]
        return None
    return None


def _js_string_literal(node: Any, content_bytes: bytes) -> str | None:
    return ts_string_literal(node, content_bytes)


def _js_is_static_expr(node: Any) -> bool:
    if node is None:
        return True
    if node.type in {"string", "number", "true", "false", "null", "undefined", "regex"}:
        return True
    if node.type == "template_string":
        return not any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "binary_expression":
        return _js_is_static_expr(node.child_by_field_name("left")) and _js_is_static_expr(
            node.child_by_field_name("right")
        )
    return False


def _js_member_chain(node: Any, content_bytes: bytes) -> tuple[Any | None, list[str | int]]:
    """Split a member/subscript chain into (root_node, [prop_or_index, ...])."""
    parts: list[str | int] = []
    curr = _js_unwrap_parens_only(node)
    while curr is not None:
        if curr.type == "member_expression":
            prop = curr.child_by_field_name("property")
            if prop is None:
                break
            parts.append(_js_text(prop, content_bytes))
            curr = _js_unwrap_parens_only(curr.child_by_field_name("object"))
        elif curr.type == "subscript_expression":
            idx = curr.child_by_field_name("index")
            if idx is None:
                break
            lit = _js_string_literal(idx, content_bytes)
            if lit is not None:
                parts.append(lit)
            elif idx.type == "number":
                try:
                    parts.append(int(_js_text(idx, content_bytes)))
                except ValueError:
                    parts.append(_js_text(idx, content_bytes))
            else:
                return curr, []
            curr = _js_unwrap_parens_only(curr.child_by_field_name("object"))
        else:
            break
    parts.reverse()
    return curr, parts


def _js_is_route_if(node: Any, content_bytes: bytes) -> bool:
    if node.type != "if_statement":
        return False
    cond = _js_unwrap_parens_only(node.child_by_field_name("condition"))
    if cond is None:
        return False
    cond_txt = _js_text(cond, content_bytes)
    if re.search(r"\b(?:path|url\.pathname|pathname)\b\s*={2,3}\s*['\"]/", cond_txt):
        return True
    if cond.type == "identifier" and "match" in cond_txt.lower():
        return True
    return ".test(" in cond_txt and "path" in cond_txt.lower()


def _js_find_scopes(
    root_node: Any,
    content_bytes: bytes,
    sink_line: int,
    handler_span: tuple[int, int] | None,
) -> tuple[Any, tuple[int, int]]:
    """Locate the enclosing function node and effective handler span."""
    fn_types = {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
    }
    enclosing_fns: list[tuple[int, int, Any]] = []
    enclosing_ifs: list[tuple[int, int, Any]] = []

    stack = [root_node]
    while stack:
        node = stack.pop()
        s_line, e_line = _js_lines(node, content_bytes)
        if not (s_line <= sink_line <= e_line):
            continue
        if node.type in fn_types:
            enclosing_fns.append((e_line - s_line, s_line, node))
        elif _js_is_route_if(node, content_bytes):
            enclosing_ifs.append((e_line - s_line, s_line, node))
        for child in reversed(node.named_children):
            stack.append(child)

    scope_node = min(enclosing_fns, key=lambda x: (x[0], -x[1]))[2] if enclosing_fns else root_node
    if handler_span is not None:
        return scope_node, handler_span
    if enclosing_ifs:
        chosen_if = min(enclosing_ifs, key=lambda x: (x[0], -x[1]))[2]
        return scope_node, _js_lines(chosen_if, content_bytes)
    return scope_node, _js_lines(scope_node, content_bytes)


def _js_consequence_exits(node: Any) -> bool:
    if node is None:
        return False
    stmts = node.named_children if node.type == "statement_block" else [node]
    return any(s.type in {"return_statement", "throw_statement"} for s in stmts)


def _js_block_has_sanitizer_guard(if_node: Any, content_bytes: bytes) -> set[str]:
    """Identify variables validated by an early-return/throw guard like `if (!/^\\d+$/.test(x))`."""
    consequence = if_node.child_by_field_name("consequence")
    if not _js_consequence_exits(consequence):
        return set()

    cond = _js_unwrap_parens_only(if_node.child_by_field_name("condition"))
    if cond is None:
        return set()

    guarded: set[str] = set()
    stack = [cond]
    while stack:
        curr = stack.pop()
        if curr.type == "unary_expression":
            inner = _js_unwrap_parens_only(curr.child_by_field_name("argument"))
            if inner and inner.type == "call_expression":
                fn = inner.child_by_field_name("function")
                args = inner.child_by_field_name("arguments")
                if fn and fn.type == "member_expression":
                    obj = _js_unwrap_parens_only(fn.child_by_field_name("object"))
                    prop = fn.child_by_field_name("property")
                    if (
                        obj
                        and prop
                        and _js_text(prop, content_bytes) == "test"
                        and obj.type == "regex"
                        and _regex_guard_is_strict(_js_text(obj, content_bytes))
                        and args
                    ):
                        for a in args.named_children:
                            guarded.add(_js_text(_js_unwrap_parens_only(a), content_bytes))
                elif (
                    fn
                    and args
                    and _js_text(fn, content_bytes) in {"Number.isInteger", "Number.isFinite"}
                ):
                    for a in args.named_children:
                        guarded.add(_js_text(_js_unwrap_parens_only(a), content_bytes))
        for ch in curr.named_children:
            stack.append(ch)
    return guarded


def _js_extract_destructure(
    pattern_node: Any,
    val_node: Any,
    line: int,
    prefix: tuple[str, ...],
    out: list[_JsDefEntry],
    content_bytes: bytes,
) -> None:
    if pattern_node.type == "object_pattern":
        for child in pattern_node.named_children:
            if child.type == "shorthand_property_identifier_pattern":
                name = _js_text(child, content_bytes)
                out.append(
                    _JsDefEntry(
                        line=line, var_name=name, expr_node=val_node, prop_path=(*prefix, name)
                    )
                )
            elif child.type == "pair_pattern":
                k_node = child.child_by_field_name("key")
                v_node = child.child_by_field_name("value")
                if k_node and v_node:
                    key_txt = _js_string_literal(k_node, content_bytes) or _js_text(
                        k_node, content_bytes
                    )
                    _js_extract_destructure(
                        v_node, val_node, line, (*prefix, key_txt), out, content_bytes
                    )
    elif pattern_node.type == "array_pattern":
        for idx, child in enumerate(pattern_node.named_children):
            if child.type == "identifier":
                out.append(
                    _JsDefEntry(
                        line=line,
                        var_name=_js_text(child, content_bytes),
                        expr_node=val_node,
                        array_index=idx,
                    )
                )
    elif pattern_node.type == "identifier":
        out.append(
            _JsDefEntry(
                line=line,
                var_name=_js_text(pattern_node, content_bytes),
                expr_node=val_node,
                prop_path=prefix,
            )
        )


def _js_collect_active_defs_and_guards(
    scope_node: Any,
    content_bytes: bytes,
    sink_line: int,
) -> tuple[list[_JsDefEntry], dict[str, int]]:
    """Walk active statements in `scope_node` up to `sink_line`, skipping non-enclosing branches."""
    defs: list[_JsDefEntry] = []
    guards: dict[str, int] = {}

    fn_nested_types = {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
    }

    def visit(node: Any) -> None:
        if node is None:
            return
        s_line, e_line = _js_lines(node, content_bytes)
        if s_line > sink_line:
            return
        if (
            node is not scope_node
            and node.type in fn_nested_types
            and not (s_line <= sink_line <= e_line)
        ):
            return

        if node.type == "if_statement":
            conseq = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            c_span = _js_lines(conseq, content_bytes) if conseq else (0, 0)
            a_span = _js_lines(alt, content_bytes) if alt else (0, 0)
            in_conseq = conseq is not None and c_span[0] <= sink_line <= c_span[1]
            in_alt = alt is not None and a_span[0] <= sink_line <= a_span[1]
            if in_conseq:
                visit(conseq)
            elif in_alt:
                visit(alt)
            elif e_line < sink_line:
                for g_var in _js_block_has_sanitizer_guard(node, content_bytes):
                    guards[g_var] = max(guards.get(g_var, 0), s_line)
            return

        if node.type == "try_statement":
            for child in node.named_children:
                if child.type == "catch_clause":
                    cs, ce = _js_lines(child, content_bytes)
                    if cs <= sink_line <= ce:
                        visit(child)
                else:
                    visit(child)
            return

        if node.type == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n and val_n and s_line <= sink_line:
                _js_extract_destructure(name_n, val_n, s_line, (), defs, content_bytes)
            return

        if node.type == "assignment_expression":
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            if left_n and right_n and s_line <= sink_line and left_n.type == "identifier":
                defs.append(
                    _JsDefEntry(
                        line=s_line, var_name=_js_text(left_n, content_bytes), expr_node=right_n
                    )
                )
            return

        for child in node.named_children:
            visit(child)

    visit(scope_node)
    return defs, guards


def _js_sink_method_priority(call_name: str, sink_kind: SinkKind) -> int:
    low = call_name.split(".")[-1]
    spec = SINK_TAINT_SPECS.get(sink_kind)
    if spec is not None and low in spec.sink_methods:
        return 10
    return 1


def _js_extract_fn_name_and_params(
    fn_node: Any, content_bytes: bytes
) -> tuple[str | None, list[str]]:
    """Extract the function's declared name (if any) and ordered formal parameter names."""
    fn_name: str | None = None
    name_node = fn_node.child_by_field_name("name")
    if name_node is not None:
        fn_name = _js_text(name_node, content_bytes)
    else:
        parent = getattr(fn_node, "parent", None)
        if parent is not None and parent.type == "variable_declarator":
            p_name = parent.child_by_field_name("name")
            if p_name is not None and p_name.type == "identifier":
                fn_name = _js_text(p_name, content_bytes)
        elif parent is not None and parent.type == "pair":
            p_key = parent.child_by_field_name("key")
            if p_key is not None:
                fn_name = _js_string_literal(p_key, content_bytes) or _js_text(p_key, content_bytes)
        elif parent is not None and parent.type == "assignment_expression":
            left = parent.child_by_field_name("left")
            if left is not None and left.type == "member_expression":
                prop = left.child_by_field_name("property")
                if prop is not None:
                    fn_name = _js_text(prop, content_bytes)

    params: list[str] = []
    params_node = fn_node.child_by_field_name("parameters")
    if params_node is not None:
        for ch in params_node.named_children:
            if ch.type == "identifier":
                params.append(_js_text(ch, content_bytes))
            elif ch.type in {"required_parameter", "optional_parameter"}:
                pat = ch.child_by_field_name("pattern")
                if pat is not None and pat.type == "identifier":
                    params.append(_js_text(pat, content_bytes))
            elif ch.type == "assignment_pattern":
                left = ch.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    params.append(_js_text(left, content_bytes))
    else:
        single = fn_node.child_by_field_name("parameter")
        if single is not None and single.type == "identifier":
            params.append(_js_text(single, content_bytes))

    return fn_name, params


def _js_find_enclosing_class_name(fn_node: Any, content_bytes: bytes) -> str | None:
    """Return enclosing class name if ``fn_node`` is a method inside a JS/TS class."""
    curr = getattr(fn_node, "parent", None)
    while curr is not None:
        if curr.type in {"class_declaration", "class"}:
            name_n = curr.child_by_field_name("name")
            if name_n is not None:
                return _js_text(name_n, content_bytes)
            return None
        curr = getattr(curr, "parent", None)
    return None


def _js_find_helper_call_sites(
    root_node: Any,
    helper_name: str,
    exclude_span: tuple[int, int],
    content_bytes: bytes,
    *,
    include_member_calls: bool = False,
) -> list[tuple[Any, int, list[Any]]]:
    """Locate same-file call sites `helper_name(arg0, ...)` outside `exclude_span`."""
    sites: list[tuple[Any, int, list[Any]]] = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            matched = (
                fn is not None
                and fn.type == "identifier"
                and _js_text(fn, content_bytes) == helper_name
            )
            if (
                not matched
                and include_member_calls
                and fn is not None
                and fn.type == "member_expression"
            ):
                obj = fn.child_by_field_name("object")
                prop = fn.child_by_field_name("property")
                matched = (
                    obj is not None
                    and _js_text(obj, content_bytes) == "this"
                    and prop is not None
                    and _js_text(prop, content_bytes) == helper_name
                )
            if matched:
                call_line = _js_lines(node, content_bytes)[0]
                if not (exclude_span[0] <= call_line <= exclude_span[1]):
                    args_n = node.child_by_field_name("arguments")
                    args = list(args_n.named_children) if args_n is not None else []
                    sites.append((node, call_line, args))
        for ch in reversed(node.named_children):
            stack.append(ch)
    return sites


def _js_find_local_function(
    root_node: Any,
    fn_name: str,
    content_bytes: bytes,
) -> tuple[Any, list[str]] | None:
    """Find a module-scoped function or method by `fn_name` and return `(node, params)`."""
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type in {
            "function_declaration",
            "generator_function_declaration",
            "function_expression",
            "arrow_function",
            "method_definition",
        }:
            name, params = _js_extract_fn_name_and_params(node, content_bytes)
            if name == fn_name:
                return node, params
        for ch in reversed(node.named_children):
            stack.append(ch)
    return None


def _js_find_return_exprs(fn_node: Any, content_bytes: bytes) -> list[tuple[int, Any]]:
    """Collect (line, expr_node) pairs returned by `fn_node` (skipping nested functions)."""
    body = fn_node.child_by_field_name("body")
    if body is None:
        return []
    if body.type != "statement_block":
        return [(_js_lines(body, content_bytes)[0], body)]

    nested_types = {
        "function_declaration",
        "function_expression",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
    }
    returns: list[tuple[int, Any]] = []
    stack = [body]
    while stack:
        node = stack.pop()
        if node is not body and node.type in nested_types:
            continue
        if node.type == "return_statement" and node.named_children:
            expr = node.named_children[0]
            returns.append((_js_lines(expr, content_bytes)[0], expr))
            continue
        for ch in reversed(node.named_children):
            stack.append(ch)
    return returns


def _js_find_sink_call(
    root_node: Any,
    content_bytes: bytes,
    sink_line: int,
    sink_kind: SinkKind,
) -> tuple[Any | None, list[Any], bool, str | None]:
    """Return (call_node, arg_nodes, is_parameterized, sanitization_reason) at `sink_line`."""
    spec = SINK_TAINT_SPECS.get(sink_kind)
    candidates: list[tuple[int, int, Any, str, list[Any] | None]] = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        s_line, e_line = _js_lines(node, content_bytes)
        if not (s_line <= sink_line <= e_line):
            continue
        if node.type in {"call_expression", "new_expression"}:
            fn_field = "constructor" if node.type == "new_expression" else "function"
            fn_node = node.child_by_field_name(fn_field)
            fn_name = _js_text(fn_node, content_bytes) if fn_node else ""
            prio = _js_sink_method_priority(fn_name, sink_kind)
            if s_line == sink_line or prio > 1:
                candidates.append((prio, node.end_byte - node.start_byte, node, fn_name, None))
        elif spec is not None and spec.sink_props and node.type == "assignment_expression":
            left_n = node.child_by_field_name("left")
            right_n = node.child_by_field_name("right")
            if left_n and right_n and left_n.type == "member_expression":
                prop_n = left_n.child_by_field_name("property")
                prop_name = _js_text(prop_n, content_bytes) if prop_n else ""
                if prop_name in spec.sink_props:
                    candidates.append(
                        (
                            10,
                            node.end_byte - node.start_byte,
                            node,
                            _js_text(left_n, content_bytes),
                            [right_n],
                        )
                    )
        for ch in node.named_children:
            stack.append(ch)

    if not candidates:
        return None, [], False, None

    candidates.sort(key=lambda x: (-x[0], x[1]))
    chosen_prio, _span, call_node, fn_name, explicit_args = candidates[0]
    if chosen_prio == 1 and len(candidates) > 1:
        line_exact = [c for c in candidates if _js_lines(c[2], content_bytes)[0] == sink_line]
        if line_exact:
            best = min(line_exact, key=lambda x: x[1])
            call_node, fn_name, explicit_args = best[2], best[3], best[4]

    if explicit_args is not None:
        args = explicit_args
    else:
        args_node = call_node.child_by_field_name("arguments")
        args = list(args_node.named_children) if args_node else []

    if spec is not None and spec.static_first_arg_safe and args:
        first_arg = args[0]
        if _js_is_static_expr(first_arg):
            if sink_kind in {SinkKind.SQL_QUERY, SinkKind.ORM_QUERY}:
                parent = call_node.parent
                has_bind = False
                while parent is not None and _js_lines(parent, content_bytes)[0] <= sink_line + 1:
                    if ".bind(" in _js_text(parent, content_bytes):
                        has_bind = True
                        break
                    parent = parent.parent
                reason = (
                    "Parameterized SQL query via static .prepare(...).bind(...)"
                    if has_bind
                    else "Static SQL query string literal passed to sink"
                )
                return call_node, args, True, reason
            if sink_kind == SinkKind.TEMPLATE_RENDER:
                return (
                    call_node,
                    args,
                    True,
                    "Static template literal passed to template render sink",
                )

    if args and all(_js_is_static_expr(a) for a in args):
        return call_node, args, True, f"Constant literal argument passed to {fn_name}"

    return call_node, args, False, None


__all__ = [
    "_JsDefEntry",
    "_js_collect_active_defs_and_guards",
    "_js_extract_fn_name_and_params",
    "_js_find_enclosing_class_name",
    "_js_find_helper_call_sites",
    "_js_find_local_function",
    "_js_find_return_exprs",
    "_js_find_scopes",
    "_js_find_sink_call",
    "_js_is_static_expr",
    "_js_lines",
    "_js_member_chain",
    "_js_parse",
    "_js_string_literal",
    "_js_text",
    "_js_unwrap_parens",
    "get_ts_parser",
    "iter_ts_nodes",
    "ts_string_literal",
]

