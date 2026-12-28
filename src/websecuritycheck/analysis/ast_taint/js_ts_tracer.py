"""JavaScript / TypeScript intra-procedural backward taint slicer."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from websecuritycheck.domain.analysis_models import SinkKind
from websecuritycheck.domain.enums import InputLocation

from ..opengrep_adapter import _IGNORED_DIRS
from .js_ts_ast_utils import (
    _js_collect_active_defs_and_guards,
    _js_extract_fn_name_and_params,
    _js_find_helper_call_sites,
    _js_find_local_function,
    _js_find_return_exprs,
    _js_find_scopes,
    _js_find_sink_call,
    _js_is_static_expr,
    _js_lines,
    _js_member_chain,
    _js_parse,
    _js_string_literal,
    _js_text,
    _js_unwrap_parens,
    _JsDefEntry,
)
from .models import (
    _JS_SUFFIXES,
    _NUMERIC_COERCION_FUNCS,
    _STRING_PROPAGATOR_METHODS,
    _TS_SUFFIXES,
    SINK_TAINT_SPECS,
    AstTaintTraceResult,
    ResolvedTaintInput,
    _resolve_repo_file,
    _route_path_params,
    deduplicate_resolved_inputs,
)

_MAX_CROSS_FILE_SCAN = 200
_JS_IMPORT_SPEC_RE = re.compile(
    r"""(?:require\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"])"""
)


def _js_latest_def(var_name: str, defs: list[_JsDefEntry], max_line: int) -> _JsDefEntry | None:
    matching = [d for d in defs if d.var_name == var_name and d.line <= max_line]
    return max(matching, key=lambda d: d.line) if matching else None


def _js_is_json_body_expr(node: Any, content_bytes: bytes) -> int | None:
    unwrapped = _js_unwrap_parens(node)
    if unwrapped is None:
        return None
    if unwrapped.type == "call_expression":
        txt = _js_text(unwrapped, content_bytes)
        if re.search(r"\b(?:request|req)\.json\(\)\s*$", txt):
            return _js_lines(unwrapped, content_bytes)[0]
    return None


def _js_is_formdata_var(
    var_name: str, defs: list[_JsDefEntry], max_line: int, content_bytes: bytes
) -> bool:
    d = _js_latest_def(var_name, defs, max_line)
    if d is None:
        return False
    txt = _js_text(d.expr_node, content_bytes)
    return "formData()" in txt


def _js_is_path_match_var(
    var_name: str, defs: list[_JsDefEntry], max_line: int, content_bytes: bytes
) -> bool:
    d = _js_latest_def(var_name, defs, max_line)
    if d is None:
        return False
    txt = _js_text(d.expr_node, content_bytes)
    return ".match(" in txt and ("path" in txt.lower() or "pathname" in txt.lower())


def _js_match_direct_source(
    node: Any,
    content_bytes: bytes,
    defs: list[_JsDefEntry],
    use_line: int,
    route_params: list[str],
    visited: frozenset[str],
) -> ResolvedTaintInput | None:
    """Recognize direct HTTP input accessor AST patterns or member accesses on them."""
    unwrapped = _js_unwrap_parens(node)
    if unwrapped is None:
        return None
    line, _ = _js_lines(unwrapped, content_bytes)

    if unwrapped.type == "call_expression":
        fn = unwrapped.child_by_field_name("function")
        args = unwrapped.child_by_field_name("arguments")
        if fn and fn.type == "member_expression" and args and args.named_children:
            prop_n = fn.child_by_field_name("property")
            obj_n = fn.child_by_field_name("object")
            prop_name = _js_text(prop_n, content_bytes) if prop_n else ""
            obj_text = _js_text(obj_n, content_bytes) if obj_n else ""
            first_arg = _js_string_literal(args.named_children[0], content_bytes)

            if prop_name == "get" and first_arg:
                if "searchParams" in obj_text or "URLSearchParams" in obj_text:
                    return ResolvedTaintInput(
                        location=InputLocation.QUERY,
                        parameter_name=first_arg,
                        accessor_snippet=f'{obj_text}.get("{first_arg}")',
                        source_file="",
                        source_line=line,
                    )
                if "headers" in obj_text:
                    return ResolvedTaintInput(
                        location=InputLocation.HEADER,
                        parameter_name=first_arg,
                        accessor_snippet=f'{obj_text}.get("{first_arg}")',
                        source_file="",
                        source_line=line,
                    )
                if re.search(
                    r"\b(?:form|formData)\b", obj_text, re.IGNORECASE
                ) or _js_is_formdata_var(obj_text, defs, line, content_bytes):
                    return ResolvedTaintInput(
                        location=InputLocation.FORM,
                        parameter_name=first_arg,
                        accessor_snippet=f'formData.get("{first_arg}")',
                        source_file="",
                        source_line=line,
                    )
                if obj_text in {"req", "request"}:
                    return ResolvedTaintInput(
                        location=InputLocation.HEADER,
                        parameter_name=first_arg,
                        accessor_snippet=f'{obj_text}.get("{first_arg}")',
                        source_file="",
                        source_line=line,
                    )

    if unwrapped.type in {"member_expression", "subscript_expression"}:
        root_n, chain = _js_member_chain(unwrapped, content_bytes)
        if root_n is not None and chain:
            root_txt = _js_text(root_n, content_bytes)
            str_chain = [str(p) for p in chain]

            if root_txt in {"req", "request"} and len(str_chain) >= 2:
                bucket = str_chain[0]
                param = ".".join(p for p in str_chain[1:] if p)
                if not param or not param.strip():
                    return None
                loc_map = {
                    "query": InputLocation.QUERY,
                    "params": InputLocation.PATH,
                    "headers": InputLocation.HEADER,
                    "cookies": InputLocation.COOKIE,
                    "body": InputLocation.JSON_BODY,
                }
                if bucket in loc_map:
                    return ResolvedTaintInput(
                        location=loc_map[bucket],
                        parameter_name=param,
                        accessor_snippet=f"req.{bucket}.{param}",
                        source_file="",
                        source_line=line,
                    )

            # Browser DOM XSS sources: location.*, window.location.*, document.URL
            if (root_txt == "location" and str_chain in (["search"], ["hash"], ["href"])) or (
                root_txt == "window"
                and len(str_chain) == 2
                and str_chain[0] == "location"
                and str_chain[1] in {"search", "hash", "href"}
            ):
                dom_prop = str_chain[-1]
                return ResolvedTaintInput(
                    location=InputLocation.DOM,
                    parameter_name=dom_prop,
                    accessor_snippet=f"location.{dom_prop}",
                    source_file="",
                    source_line=line,
                )
            if root_txt == "document" and str_chain in (["URL"], ["documentURI"], ["referrer"]):
                dom_prop = str_chain[0]
                return ResolvedTaintInput(
                    location=InputLocation.DOM,
                    parameter_name=dom_prop,
                    accessor_snippet=f"document.{dom_prop}",
                    source_file="",
                    source_line=line,
                )

            if root_n.type == "call_expression" and re.search(r"\.(?:json)\(\)\s*$", root_txt):
                param = ".".join(p for p in str_chain if p)
                if not param or not param.strip():
                    return None
                return ResolvedTaintInput(
                    location=InputLocation.JSON_BODY,
                    parameter_name=param,
                    accessor_snippet=f"body.{param}",
                    source_file="",
                    source_line=line,
                )

            if len(chain) == 1 and isinstance(chain[0], int) and root_n.type == "identifier":
                idx = chain[0]
                if idx >= 1 and _js_is_path_match_var(root_txt, defs, line, content_bytes):
                    param_name = (
                        route_params[idx - 1] if idx - 1 < len(route_params) else f"match_{idx}"
                    )
                    return ResolvedTaintInput(
                        location=InputLocation.PATH,
                        parameter_name=param_name,
                        accessor_snippet=f"route.params.{param_name}",
                        source_file="",
                        source_line=line,
                    )

            if root_n.type == "identifier" and root_txt not in visited:
                resolved_def = _js_latest_def(root_txt, defs, use_line)
                if resolved_def is not None:
                    full_chain = [*resolved_def.prop_path, *str_chain]
                    json_line = _js_is_json_body_expr(resolved_def.expr_node, content_bytes)
                    if json_line is not None and full_chain:
                        param = ".".join(full_chain)
                        return ResolvedTaintInput(
                            location=InputLocation.JSON_BODY,
                            parameter_name=param,
                            accessor_snippet=f"body.{param}",
                            source_file="",
                            source_line=resolved_def.line,
                        )
                    if resolved_def.expr_node.type in {"member_expression", "subscript_expression"}:
                        base_root, base_chain = _js_member_chain(
                            resolved_def.expr_node, content_bytes
                        )
                        if base_root and base_root.type == "identifier":
                            b_def = _js_latest_def(
                                _js_text(base_root, content_bytes), defs, resolved_def.line
                            )
                            if (
                                b_def
                                and _js_is_json_body_expr(b_def.expr_node, content_bytes)
                                is not None
                            ):
                                full_p = ".".join(
                                    [*b_def.prop_path, *(str(x) for x in base_chain), *str_chain]
                                )
                                if full_p:
                                    return ResolvedTaintInput(
                                        location=InputLocation.JSON_BODY,
                                        parameter_name=full_p,
                                        accessor_snippet=f"body.{full_p}",
                                        source_file="",
                                        source_line=b_def.line,
                                    )

    return None


@dataclass(frozen=True, slots=True)
class _JsTraceContext:
    """Immutable per-sink tracing context for JS/TS backward slicing."""

    file_path: str
    content_bytes: bytes
    defs: list[_JsDefEntry]
    guards: dict[str, int]
    route_params: list[str]
    sink_kind: SinkKind | None = None
    root_node: Any | None = None
    scope_node: Any | None = None
    helper_name: str | None = None
    helper_params: tuple[str, ...] = ()
    helper_depth: int = 0
    repo_root: Path | None = None
    param_bindings: dict[str, tuple[Any, _JsTraceContext, int]] | None = None


def _js_import_targets_file(caller_rel: str, specifier: str, target_rel: str) -> bool:
    if not specifier.startswith("."):
        return False
    base_dir = posixpath.dirname(caller_rel)
    joined = posixpath.normpath(posixpath.join(base_dir, specifier))
    if joined.startswith(".."):
        return False
    if joined == target_rel:
        return True
    for ext in (*_JS_SUFFIXES, *_TS_SUFFIXES):
        if f"{joined}{ext}" == target_rel or f"{joined}/index{ext}" == target_rel:
            return True
    return False


def _js_extract_imported_bindings(
    root_node: Any,
    caller_rel: str,
    target_rel: str,
    helper_name: str,
    content_bytes: bytes,
) -> tuple[set[str], set[str]]:
    """Return `(direct_fn_aliases, module_aliases)` imported from `target_rel` via AST."""
    direct_aliases: set[str] = set()
    module_aliases: set[str] = set()

    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "import_statement":
            src_n = node.child_by_field_name("source")
            spec = _js_string_literal(src_n, content_bytes) if src_n else None
            if spec and _js_import_targets_file(caller_rel, spec, target_rel):
                for ch in node.named_children:
                    if ch.type == "import_clause":
                        for clause_ch in ch.named_children:
                            if clause_ch.type == "identifier":
                                name = _js_text(clause_ch, content_bytes)
                                module_aliases.add(name)
                                if name == helper_name:
                                    direct_aliases.add(name)
                            elif clause_ch.type == "namespace_import":
                                for ns_ch in clause_ch.named_children:
                                    if ns_ch.type == "identifier":
                                        module_aliases.add(_js_text(ns_ch, content_bytes))
                            elif clause_ch.type == "named_imports":
                                for spec_n in clause_ch.named_children:
                                    if spec_n.type == "import_specifier":
                                        orig_n = spec_n.child_by_field_name("name")
                                        alias_n = spec_n.child_by_field_name("alias")
                                        orig = _js_text(orig_n, content_bytes) if orig_n else ""
                                        local = (
                                            _js_text(alias_n, content_bytes) if alias_n else orig
                                        )
                                        if orig == helper_name and local:
                                            direct_aliases.add(local)
            continue

        if node.type == "variable_declarator":
            name_n = node.child_by_field_name("name")
            val_n = node.child_by_field_name("value")
            if name_n and val_n and val_n.type == "call_expression":
                fn_n = val_n.child_by_field_name("function")
                args_n = val_n.child_by_field_name("arguments")
                if (
                    fn_n
                    and _js_text(fn_n, content_bytes) == "require"
                    and args_n
                    and args_n.named_children
                ):
                    spec = _js_string_literal(args_n.named_children[0], content_bytes)
                    if spec and _js_import_targets_file(caller_rel, spec, target_rel):
                        if name_n.type == "identifier":
                            mod_name = _js_text(name_n, content_bytes)
                            module_aliases.add(mod_name)
                            if mod_name == helper_name:
                                direct_aliases.add(mod_name)
                        elif name_n.type == "object_pattern":
                            for pat in name_n.named_children:
                                if pat.type == "shorthand_property_identifier_pattern":
                                    p_txt = _js_text(pat, content_bytes)
                                    if p_txt == helper_name:
                                        direct_aliases.add(p_txt)
                                elif pat.type == "pair_pattern":
                                    k_n = pat.child_by_field_name("key")
                                    v_n = pat.child_by_field_name("value")
                                    if (
                                        k_n
                                        and v_n
                                        and _js_text(k_n, content_bytes) == helper_name
                                        and v_n.type == "identifier"
                                    ):
                                        direct_aliases.add(_js_text(v_n, content_bytes))
            continue

        for ch in reversed(node.named_children):
            stack.append(ch)

    return direct_aliases, module_aliases


def _js_find_imported_call_sites(
    root_node: Any,
    helper_name: str,
    direct_aliases: set[str],
    module_aliases: set[str],
    content_bytes: bytes,
) -> list[tuple[Any, int, list[Any]]]:
    """Find calls to `direct_alias(...)` or `module_alias.helper_name(...)`."""
    sites: list[tuple[Any, int, list[Any]]] = []
    stack = [root_node]
    while stack:
        node = stack.pop()
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            matched = False
            if fn is not None and fn.type == "identifier":
                matched = _js_text(fn, content_bytes) in direct_aliases
            elif fn is not None and fn.type == "member_expression":
                obj = fn.child_by_field_name("object")
                prop = fn.child_by_field_name("property")
                if (
                    obj is not None
                    and prop is not None
                    and obj.type == "identifier"
                    and _js_text(obj, content_bytes) in module_aliases
                    and _js_text(prop, content_bytes) == helper_name
                ):
                    matched = True
            if matched:
                call_line = _js_lines(node, content_bytes)[0]
                args_n = node.child_by_field_name("arguments")
                args = list(args_n.named_children) if args_n is not None else []
                sites.append((node, call_line, args))
        for ch in reversed(node.named_children):
            stack.append(ch)
    return sites


def _js_trace_local_import_callers(
    ctx: _JsTraceContext,
    param_idx: int,
    param_name: str,
    trail: tuple[str, ...],
    in_where: bool,
) -> tuple[list[ResolvedTaintInput], bool]:
    """Bounded 1-hop cross-file local-import caller search for `ctx.helper_name`."""
    if ctx.repo_root is None or not ctx.helper_name:
        return [], False
    helper_name = ctx.helper_name
    hop_found: list[ResolvedTaintInput] = []
    hop_san = False
    scanned = 0

    for cand in sorted(ctx.repo_root.rglob("*")):
        if scanned >= _MAX_CROSS_FILE_SCAN:
            break
        if not cand.is_file():
            continue
        suffix = cand.suffix.lower()
        if suffix not in _JS_SUFFIXES and suffix not in _TS_SUFFIXES:
            continue
        try:
            rel_posix = cand.relative_to(ctx.repo_root).as_posix()
        except ValueError:
            continue
        if rel_posix == ctx.file_path or any(
            part in _IGNORED_DIRS for part in Path(rel_posix).parts
        ):
            continue
        safe_path = _resolve_repo_file(ctx.repo_root, rel_posix)
        if safe_path is None:
            continue
        scanned += 1
        try:
            caller_bytes = safe_path.read_bytes()
        except OSError:
            continue
        caller_text = caller_bytes.decode("utf-8", errors="replace")
        if helper_name not in caller_text:
            continue
        specs = [m.group(1) or m.group(2) for m in _JS_IMPORT_SPEC_RE.finditer(caller_text)]
        if not any(_js_import_targets_file(rel_posix, sp, ctx.file_path) for sp in specs if sp):
            continue

        caller_tree = _js_parse(caller_bytes, is_ts=suffix in _TS_SUFFIXES)
        if caller_tree is None:
            continue
        direct_aliases, module_aliases = _js_extract_imported_bindings(
            caller_tree.root_node, rel_posix, ctx.file_path, helper_name, caller_bytes
        )
        if not direct_aliases and not module_aliases:
            continue
        sites = _js_find_imported_call_sites(
            caller_tree.root_node, helper_name, direct_aliases, module_aliases, caller_bytes
        )
        for _c_node, c_line, c_args in sites:
            if param_idx >= len(c_args):
                continue
            caller_scope, _ = _js_find_scopes(caller_tree.root_node, caller_bytes, c_line, None)
            c_defs, c_guards = _js_collect_active_defs_and_guards(
                caller_scope, caller_bytes, c_line
            )
            hop_step = f"{rel_posix}:{c_line} (call_arg: {helper_name}({param_name}))"
            caller_ctx = _JsTraceContext(
                file_path=rel_posix,
                content_bytes=caller_bytes,
                defs=c_defs,
                guards=c_guards,
                route_params=ctx.route_params,
                sink_kind=ctx.sink_kind,
                root_node=caller_tree.root_node,
                scope_node=caller_scope,
                helper_depth=1,
            )
            res, san = _js_resolve_expr(
                c_args[param_idx],
                caller_ctx,
                use_line=c_line,
                visited=frozenset(),
                trail=(hop_step, *trail),
                in_where=in_where,
            )
            hop_found.extend(res)
            hop_san = hop_san or san

    return hop_found, hop_san and not hop_found


def _js_is_sink_sanitizer(fn_txt: str, sink_kind: SinkKind | None, *, in_where: bool) -> bool:
    if sink_kind is None:
        return False
    spec = SINK_TAINT_SPECS.get(sink_kind)
    if spec is None or not spec.sanitizers:
        return False
    short = fn_txt.split(".")[-1]
    if short not in spec.sanitizers:
        return False
    return not (sink_kind == SinkKind.NOSQL_QUERY and short == "String" and in_where)


def _js_resolve_expr(
    node: Any,
    ctx: _JsTraceContext,
    *,
    use_line: int,
    visited: frozenset[str],
    trail: tuple[str, ...],
    in_where: bool = False,
) -> tuple[list[ResolvedTaintInput], bool]:
    """Recursively trace an expression backward along def-use edges."""
    if node is None:
        return [], False
    unwrapped = _js_unwrap_parens(node)
    if unwrapped is None or _js_is_static_expr(unwrapped):
        return [], False

    content_bytes = ctx.content_bytes
    expr_txt = _js_text(unwrapped, content_bytes).strip()
    if expr_txt in ctx.guards and ctx.guards[expr_txt] < use_line:
        return [], True

    direct = _js_match_direct_source(
        unwrapped, content_bytes, ctx.defs, use_line, ctx.route_params, visited
    )
    if direct is not None:
        src_step = f"{ctx.file_path}:{direct.source_line} (source: {direct.accessor_snippet})"
        return [
            direct.model_copy(
                update={
                    "source_file": ctx.file_path,
                    "propagation_steps": (src_step, *trail),
                }
            )
        ], False

    def _rec(target: Any, *, next_where: bool = in_where) -> tuple[list[ResolvedTaintInput], bool]:
        return _js_resolve_expr(
            target, ctx, use_line=use_line, visited=visited, trail=trail, in_where=next_where
        )

    if unwrapped.type == "template_string":
        all_found: list[ResolvedTaintInput] = []
        any_sanitized = False
        for ch in unwrapped.named_children:
            if ch.type == "template_substitution" and ch.named_children:
                res, san = _rec(ch.named_children[0])
                all_found.extend(res)
                any_sanitized = any_sanitized or san
        return all_found, any_sanitized and not all_found

    if unwrapped.type == "binary_expression":
        res_l, san_l = _rec(unwrapped.child_by_field_name("left"))
        res_r, san_r = _rec(unwrapped.child_by_field_name("right"))
        combined = [*res_l, *res_r]
        return combined, (san_l or san_r) and not combined

    if unwrapped.type == "ternary_expression":
        res_c, _ = _rec(unwrapped.child_by_field_name("consequence"))
        res_a, _ = _rec(unwrapped.child_by_field_name("alternative"))
        return [*res_c, *res_a], False

    if unwrapped.type == "object":
        all_found = []
        any_sanitized = False
        for ch in unwrapped.named_children:
            if ch.type == "pair":
                key_n = ch.child_by_field_name("key")
                val_n = ch.child_by_field_name("value")
                key_txt = (
                    (_js_string_literal(key_n, content_bytes) or _js_text(key_n, content_bytes))
                    if key_n
                    else ""
                )
                res, san = _rec(val_n, next_where=(in_where or key_txt == "$where"))
                all_found.extend(res)
                any_sanitized = any_sanitized or san
            elif ch.type == "shorthand_property_identifier":
                res, san = _rec(ch)
                all_found.extend(res)
                any_sanitized = any_sanitized or san
            elif ch.type == "spread_element" and ch.named_children:
                res, san = _rec(ch.named_children[0])
                all_found.extend(res)
                any_sanitized = any_sanitized or san
        return all_found, any_sanitized and not all_found

    if unwrapped.type == "array":
        all_found = []
        any_sanitized = False
        for ch in unwrapped.named_children:
            target_ch = (
                ch.named_children[0]
                if ch.type == "spread_element" and ch.named_children
                else ch
            )
            res, san = _rec(target_ch)
            all_found.extend(res)
            any_sanitized = any_sanitized or san
        return all_found, any_sanitized and not all_found

    if unwrapped.type == "new_expression":
        ctor = unwrapped.child_by_field_name("constructor")
        ctor_txt = _js_text(ctor, content_bytes) if ctor else ""
        if _js_is_sink_sanitizer(ctor_txt, ctx.sink_kind, in_where=in_where):
            return [], True

    if unwrapped.type == "call_expression":
        fn = unwrapped.child_by_field_name("function")
        args = unwrapped.child_by_field_name("arguments")
        fn_txt = _js_text(fn, content_bytes) if fn else ""
        if fn_txt in _NUMERIC_COERCION_FUNCS:
            return [], True
        if _js_is_sink_sanitizer(fn_txt, ctx.sink_kind, in_where=in_where):
            return [], True
        if fn and fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            obj = fn.child_by_field_name("object")
            if prop and _js_text(prop, content_bytes) in _STRING_PROPAGATOR_METHODS:
                return _rec(obj)
        if fn_txt == "String" and args and args.named_children:
            return _rec(args.named_children[0])
        # Bounded 1-hop same-file return-value helper tracing
        if (
            ctx.helper_depth == 0
            and ctx.root_node is not None
            and fn is not None
            and fn.type == "identifier"
            and args is not None
        ):
            local_fn = _js_find_local_function(ctx.root_node, fn_txt, content_bytes)
            if local_fn is not None:
                fn_node, fn_params = local_fn
                ret_exprs = _js_find_return_exprs(fn_node, content_bytes)
                call_args = list(args.named_children)
                if ret_exprs and fn_params:
                    bindings: dict[str, tuple[Any, _JsTraceContext, int]] = {}
                    for idx, p_name in enumerate(fn_params):
                        if idx < len(call_args):
                            bindings[p_name] = (
                                call_args[idx],
                                replace(ctx, helper_depth=1),
                                use_line,
                            )
                    ret_found: list[ResolvedTaintInput] = []
                    ret_san = False
                    for ret_line, ret_expr in ret_exprs:
                        h_defs, h_guards = _js_collect_active_defs_and_guards(
                            fn_node, content_bytes, ret_line
                        )
                        helper_ctx = replace(
                            ctx,
                            defs=h_defs,
                            guards=h_guards,
                            scope_node=fn_node,
                            helper_name=None,
                            helper_params=(),
                            helper_depth=1,
                            param_bindings=bindings,
                        )
                        hop_step = f"{ctx.file_path}:{ret_line} (return_helper: {fn_txt})"
                        res, san = _js_resolve_expr(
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

    if unwrapped.type in {"identifier", "shorthand_property_identifier"}:
        if expr_txt in visited:
            return [], False
        d = _js_latest_def(expr_txt, ctx.defs, use_line)
        if d is None:
            if ctx.param_bindings and expr_txt in ctx.param_bindings:
                arg_node, caller_ctx, call_line = ctx.param_bindings[expr_txt]
                return _js_resolve_expr(
                    arg_node,
                    caller_ctx,
                    use_line=call_line,
                    visited=frozenset(),
                    trail=trail,
                    in_where=in_where,
                )
            # Bounded 1-hop intra-file (or local-import) helper parameter tracing.
            if (
                ctx.helper_depth == 0
                and ctx.root_node is not None
                and ctx.scope_node is not None
                and ctx.helper_name
                and expr_txt in ctx.helper_params
            ):
                param_idx = ctx.helper_params.index(expr_txt)
                exclude_span = _js_lines(ctx.scope_node, content_bytes)
                sites = _js_find_helper_call_sites(
                    ctx.root_node, ctx.helper_name, exclude_span, content_bytes
                )
                hop_found: list[ResolvedTaintInput] = []
                hop_san = False
                for _c_node, c_line, c_args in sites:
                    if param_idx >= len(c_args):
                        continue
                    caller_scope, _ = _js_find_scopes(ctx.root_node, content_bytes, c_line, None)
                    c_defs, c_guards = _js_collect_active_defs_and_guards(
                        caller_scope, content_bytes, c_line
                    )
                    hop_step = f"{ctx.file_path}:{c_line} (call_arg: {ctx.helper_name}({expr_txt}))"
                    caller_ctx = replace(
                        ctx,
                        defs=c_defs,
                        guards=c_guards,
                        scope_node=caller_scope,
                        helper_name=None,
                        helper_params=(),
                        helper_depth=1,
                    )
                    res, san = _js_resolve_expr(
                        c_args[param_idx],
                        caller_ctx,
                        use_line=c_line,
                        visited=frozenset(),
                        trail=(hop_step, *trail),
                        in_where=in_where,
                    )
                    hop_found.extend(res)
                    hop_san = hop_san or san
                if not sites and ctx.repo_root is not None:
                    return _js_trace_local_import_callers(
                        ctx, param_idx, expr_txt, trail, in_where
                    )
                return hop_found, hop_san and not hop_found
            return [], False

        if expr_txt in ctx.guards and ctx.guards[expr_txt] < use_line:
            return [], True

        if d.prop_path:
            prop_joined = ".".join(d.prop_path)
            json_line = _js_is_json_body_expr(d.expr_node, content_bytes)
            if json_line is not None:
                snippet = f"body.{prop_joined}"
                src_step = f"{ctx.file_path}:{d.line} (source: {snippet})"
                return [
                    ResolvedTaintInput(
                        location=InputLocation.JSON_BODY,
                        parameter_name=prop_joined,
                        accessor_snippet=snippet,
                        source_file=ctx.file_path,
                        source_line=d.line,
                        propagation_steps=(src_step, *trail),
                    )
                ], False
            base_expr = _js_unwrap_parens(d.expr_node)
            if base_expr and base_expr.type == "identifier":
                base_def = _js_latest_def(_js_text(base_expr, content_bytes), ctx.defs, d.line)
                if (
                    base_def
                    and _js_is_json_body_expr(base_def.expr_node, content_bytes) is not None
                ):
                    full_p = ".".join([*base_def.prop_path, *d.prop_path])
                    snippet = f"body.{full_p}"
                    src_step = f"{ctx.file_path}:{d.line} (source: {snippet})"
                    return [
                        ResolvedTaintInput(
                            location=InputLocation.JSON_BODY,
                            parameter_name=full_p,
                            accessor_snippet=snippet,
                            source_file=ctx.file_path,
                            source_line=d.line,
                            propagation_steps=(src_step, *trail),
                        )
                    ], False

        if d.array_index is not None and d.array_index >= 1:
            base_expr = _js_unwrap_parens(d.expr_node)
            if (
                base_expr
                and base_expr.type == "identifier"
                and _js_is_path_match_var(
                    _js_text(base_expr, content_bytes), ctx.defs, d.line, content_bytes
                )
            ):
                p_name = (
                    ctx.route_params[d.array_index - 1]
                    if d.array_index - 1 < len(ctx.route_params)
                    else f"match_{d.array_index}"
                )
                snippet = f"route.params.{p_name}"
                return [
                    ResolvedTaintInput(
                        location=InputLocation.PATH,
                        parameter_name=p_name,
                        accessor_snippet=snippet,
                        source_file=ctx.file_path,
                        source_line=d.line,
                        propagation_steps=(f"{ctx.file_path}:{d.line} (source: {snippet})", *trail),
                    )
                ], False

        prop_step = f"{ctx.file_path}:{d.line} (propagator: {expr_txt})"
        return _js_resolve_expr(
            d.expr_node,
            ctx,
            use_line=d.line,
            visited=visited | {expr_txt},
            trail=(prop_step, *trail),
            in_where=in_where,
        )

    return [], False


def _js_collect_handler_candidate_inputs(
    scope_node: Any,
    content_bytes: bytes,
    defs: list[_JsDefEntry],
    handler_span: tuple[int, int],
    sink_line: int,
    route_params: list[str],
) -> tuple[str, ...]:
    """Collect input names actually referenced inside [handler_start..sink_line]."""
    names: set[str] = set()
    h_start = handler_span[0]
    upper_line = min(sink_line, handler_span[1])

    for d in defs:
        if h_start <= d.line <= upper_line and d.prop_path:
            base = _js_unwrap_parens(d.expr_node)
            if base and base.type == "identifier":
                b_def = _js_latest_def(_js_text(base, content_bytes), defs, d.line)
                if b_def and _js_is_json_body_expr(b_def.expr_node, content_bytes) is not None:
                    names.add(".".join([*b_def.prop_path, *d.prop_path]))
            elif d.expr_node and _js_is_json_body_expr(d.expr_node, content_bytes) is not None:
                names.add(".".join(d.prop_path))

    stack = [scope_node]
    while stack:
        node = stack.pop()
        s_line, e_line = _js_lines(node, content_bytes)
        if e_line < h_start or s_line > upper_line:
            continue
        if h_start <= s_line <= upper_line and node.type in {
            "call_expression",
            "member_expression",
            "subscript_expression",
        }:
            matched = _js_match_direct_source(
                node, content_bytes, defs, s_line, route_params, frozenset()
            )
            if matched is not None:
                if not (
                    matched.location == InputLocation.HEADER
                    and matched.parameter_name.casefold() == "content-type"
                ):
                    names.add(matched.parameter_name)
                continue
        for ch in node.named_children:
            stack.append(ch)
    return tuple(sorted(names))


def _analyze_js_ts_sink(
    content_bytes: bytes,
    *,
    file_path: str,
    sink_line: int,
    sink_kind: SinkKind,
    is_ts: bool,
    handler_span: tuple[int, int] | None,
    route_path: str | None,
    repo_root: Path | None = None,
    max_hop_depth: int = 4,
    ast_cache: Any = None,
    parsed_tree: Any = None,
) -> AstTaintTraceResult:
    text_lines = content_bytes.decode("utf-8", errors="replace").splitlines()
    raw_line = text_lines[sink_line - 1].strip() if 1 <= sink_line <= len(text_lines) else None

    tree = parsed_tree if parsed_tree is not None else _js_parse(content_bytes, is_ts=is_ts)
    if tree is None:
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            sink_code_line=raw_line,
        )

    scope_node, effective_span = _js_find_scopes(
        tree.root_node, content_bytes, sink_line, handler_span
    )
    route_params = _route_path_params(route_path)
    defs, guards = _js_collect_active_defs_and_guards(scope_node, content_bytes, sink_line)
    candidate_names = _js_collect_handler_candidate_inputs(
        scope_node, content_bytes, defs, effective_span, sink_line, route_params
    )

    call_node, args, is_safe, safe_reason = _js_find_sink_call(
        tree.root_node, content_bytes, sink_line, sink_kind
    )
    if call_node is None or not args:
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=effective_span[0],
            handler_end_line=effective_span[1],
            sink_code_line=raw_line,
            candidate_input_names_in_handler=candidate_names,
        )

    if is_safe:
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=effective_span[0],
            handler_end_line=effective_span[1],
            sink_code_line=raw_line,
            has_taint_flow=False,
            is_sanitized_or_parameterized=True,
            sanitization_reason=safe_reason,
            candidate_input_names_in_handler=candidate_names,
        )

    sink_call_txt = _js_text(call_node, content_bytes)[:120]
    sink_step = f"{file_path}:{sink_line} (sink: {sink_call_txt})"
    helper_name, helper_params_list = _js_extract_fn_name_and_params(scope_node, content_bytes)
    ctx = _JsTraceContext(
        file_path=file_path,
        content_bytes=content_bytes,
        defs=defs,
        guards=guards,
        route_params=route_params,
        sink_kind=sink_kind,
        root_node=tree.root_node,
        scope_node=scope_node,
        helper_name=helper_name,
        helper_params=tuple(helper_params_list),
        helper_depth=0,
        repo_root=repo_root,
    )
    all_resolved: list[ResolvedTaintInput] = []
    any_guard_sanitized = False

    for arg in args:
        found, san = _js_resolve_expr(
            arg,
            ctx,
            use_line=sink_line,
            visited=frozenset(),
            trail=(sink_step,),
        )
        all_resolved.extend(found)
        any_guard_sanitized = any_guard_sanitized or san

    unique_resolved = deduplicate_resolved_inputs(all_resolved)

    if not unique_resolved and any_guard_sanitized:
        return AstTaintTraceResult(
            file_path=file_path,
            sink_line=sink_line,
            sink_kind=sink_kind,
            handler_start_line=effective_span[0],
            handler_end_line=effective_span[1],
            sink_code_line=raw_line,
            has_taint_flow=False,
            is_sanitized_or_parameterized=True,
            sanitization_reason="Pre-sink numeric coercion or strict regex guard",
            candidate_input_names_in_handler=candidate_names,
        )

    steps = list(unique_resolved[0].propagation_steps) if unique_resolved else []
    return AstTaintTraceResult(
        file_path=file_path,
        sink_line=sink_line,
        sink_kind=sink_kind,
        handler_start_line=effective_span[0],
        handler_end_line=effective_span[1],
        sink_code_line=raw_line,
        has_taint_flow=bool(unique_resolved),
        resolved_sources=unique_resolved,
        dataflow_steps=tuple(steps),
        candidate_input_names_in_handler=candidate_names,
    )


__all__ = ["_analyze_js_ts_sink"]
