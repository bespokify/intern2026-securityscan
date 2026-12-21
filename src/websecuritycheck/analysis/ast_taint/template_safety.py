"""Bounded, repo-jailed template unescaped-directive safety gate for XSS render sinks."""

from __future__ import annotations

import os
import re
from pathlib import Path

from ..repo_fs import (
    IGNORED_DIRS,
    is_symlink_or_junction,
    iter_repo_files,
    read_repo_text_safe,
    resolve_repo_file,
)

SAFE_ESCAPED_TEMPLATE_REASON = "SAFE_ESCAPED_TEMPLATE"

_JS_RENDER_ANY_RE = re.compile(r"\.\s*render\s*\(")
_JS_RENDER_LITERAL_RE = re.compile(
    r"\.\s*render\s*\(\s*(['\"`])([^'\"`\r\n]{1,200})\1",
)
_PY_RENDER_ANY_RE = re.compile(r"(?<![A-Za-z0-9_.])render\s*\(")
_PY_RENDER_LITERAL_RE = re.compile(
    r"(?<![A-Za-z0-9_.])render\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*\s*,\s*(['\"])([^'\"\r\n]{1,200})\1",
)
_EJS_UNESCAPED_RE = re.compile(r"<%-")
_PUG_UNESCAPED_RE = re.compile(r"!=|!\{")
_HBS_UNESCAPED_RE = re.compile(r"\{\{\{|\{\{&")
_SAFE_FILTER_RE = re.compile(r"\|\s*safe\b", re.IGNORECASE)
_AUTOESCAPE_OFF_RE = re.compile(
    r"\{%\s*autoescape\s+(?:off|false)\s*%\}",
    re.IGNORECASE,
)

_JS_TEMPLATE_EXTS = (".ejs", ".pug", ".hbs", ".handlebars", ".njk")
_EJS_EXTS = frozenset({".ejs"})
_PUG_EXTS = frozenset({".pug", ".jade"})
_HBS_EXTS = frozenset({".hbs", ".handlebars"})
_JINJA_LIKE_EXTS = frozenset({".html", ".htm", ".njk", ".nunjucks", ".j2", ".jinja", ".jinja2"})
_MAX_TEMPLATE_BYTES = 512 * 1024


def _has_jinja_safe_filter(text: str) -> bool:
    """Linear-time scan for ``| safe`` inside ``{{ ... }}`` interpolations."""
    pos = 0
    while True:
        open_idx = text.find("{{", pos)
        if open_idx == -1:
            return False
        close_idx = text.find("}}", open_idx + 2)
        if close_idx == -1:
            return False
        if _SAFE_FILTER_RE.search(text[open_idx + 2 : close_idx]):
            return True
        pos = close_idx + 2


def _has_interpolation_in_script_block(text: str) -> bool:
    """Linear-time scan detecting ``{{ ... }}`` inside HTML ``<script>`` blocks."""
    low = text.lower()
    length = len(low)
    pos = 0
    while pos < length:
        start = low.find("<script", pos)
        if start == -1:
            return False
        after = start + 7
        if after < length and (low[after].isalnum() or low[after] in {"_", "-"}):
            pos = after
            continue
        tag_end = low.find(">", after)
        if tag_end == -1:
            return False
        body_start = tag_end + 1
        close_idx = low.find("</script>", body_start)
        body_end = length if close_idx == -1 else close_idx
        open_idx = text.find("{{", body_start, body_end)
        if open_idx != -1 and text.find("}}", open_idx + 2, body_end) != -1:
            return True
        if close_idx == -1:
            # No closing </script>; we already scanned the entire remainder once.
            return False
        pos = close_idx + 9
    return False


def _has_unescaped_directive(tpl_text: str, suffix: str) -> bool:
    """Return True if template contains unescaped output directives or suffix is unknown."""
    ext = suffix.lower()
    if ext in _EJS_EXTS:
        return _EJS_UNESCAPED_RE.search(tpl_text) is not None
    if ext in _PUG_EXTS:
        return _PUG_UNESCAPED_RE.search(tpl_text) is not None
    if ext in _HBS_EXTS:
        return _HBS_UNESCAPED_RE.search(tpl_text) is not None
    if ext in _JINJA_LIKE_EXTS:
        return (
            _has_jinja_safe_filter(tpl_text)
            or _AUTOESCAPE_OFF_RE.search(tpl_text) is not None
            or _has_interpolation_in_script_block(tpl_text)
        )
    # Unknown template engine: fail closed (keep finding).
    return True


def _candidate_entry_exists(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except OSError:
        return False


def _find_template_rel_path(
    resolved_root: Path,
    raw_name: str,
    *,
    is_js: bool,
    source_file: Path | None = None,
) -> str | None:
    cleaned = raw_name.strip().lstrip("/")
    if not cleaned or "\x00" in cleaned or ".." in Path(cleaned).parts or "\\" in cleaned:
        return None

    has_known_ext = Path(cleaned).suffix.lower() in (
        _EJS_EXTS | _PUG_EXTS | _HBS_EXTS | _JINJA_LIKE_EXTS
    )
    if is_js:
        names = (
            [cleaned]
            if has_known_ext
            else [*(f"{cleaned}{ext}" for ext in _JS_TEMPLATE_EXTS), cleaned]
        )
        folder = "views"
    else:
        names = [cleaned]
        folder = "templates"

    direct_candidates: list[str] = []
    if source_file is not None:
        for anc in source_file.parents:
            try:
                rel_anc = anc.relative_to(resolved_root)
            except ValueError:
                break
            prefix = "" if rel_anc == Path(".") else f"{rel_anc.as_posix()}/"
            for nm in names:
                direct_candidates.append(f"{prefix}{folder}/{nm}")
            if anc == resolved_root:
                break
    for nm in names:
        direct_candidates.append(f"{folder}/{nm}")
        direct_candidates.append(nm)

    seen: set[str] = set()
    for rel_cand in direct_candidates:
        if rel_cand in seen:
            continue
        seen.add(rel_cand)
        resolved = resolve_repo_file(
            resolved_root,
            rel_cand,
            max_bytes=_MAX_TEMPLATE_BYTES,
            check_exposure=False,
        )
        if resolved is not None:
            return rel_cand
        # Do not skip past an existing unsafe/oversized app-local template to a decoy root file.
        if _candidate_entry_exists(resolved_root / rel_cand):
            return None

    suffixes = tuple(f"/{nm}" for nm in names)
    for cand in iter_repo_files(resolved_root, skip_dirs=IGNORED_DIRS):
        try:
            rel_posix = cand.relative_to(resolved_root).as_posix()
        except ValueError:
            continue
        if any(f"/{rel_posix}".endswith(suf) for suf in suffixes):
            resolved = resolve_repo_file(
                resolved_root,
                rel_posix,
                max_bytes=_MAX_TEMPLATE_BYTES,
                check_exposure=False,
            )
            return rel_posix if resolved is not None else None

    return None


def check_template_render_safety(
    repo_root: Path,
    file_path: str,
    sink_line: int,
) -> tuple[bool, str | None]:
    """Return ``(True, SAFE_ESCAPED_TEMPLATE)`` only when a template is proven auto-escaped.

    Non-template sinks (e.g. ``res.send``, ``HttpResponse``, ``innerHTML``) return
    ``(False, None)`` untouched. Template renders (Express ``res.render(...)`` or
    Django ``render(request, ...)``) fail closed (keep finding, ``(False, None)``)
    whenever the template name is dynamic, missing, outside the repo, oversized
    (``> 512KB``), unreadable, uses an unknown engine, or contains unescaped directives
    (EJS ``<%-``, Pug ``!=`` / ``!{}``, Handlebars ``{{{...}}}`` / ``{{&...}}``,
    Nunjucks/Jinja/Django ``| safe`` / ``{% autoescape off|false %}`` / ``{{ ... }}``
    inside ``<script>``).
    """
    raw_root = Path(repo_root)
    if is_symlink_or_junction(raw_root):
        return False, None
    try:
        resolved_root = raw_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return False, None

    src_file = resolve_repo_file(resolved_root, file_path, check_exposure=False)
    if src_file is None:
        return False, None

    suffix = src_file.suffix.lower()
    is_js = suffix in {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
    is_py = suffix == ".py"
    if not (is_js or is_py):
        return False, None

    src_text = read_repo_text_safe(resolved_root, file_path, check_exposure=False)
    if src_text is None:
        return False, None
    lines = src_text.splitlines()
    if sink_line < 1 or sink_line > len(lines):
        return False, None

    # Locate the enclosing render(...) call at or immediately above sink_line
    # (Opengrep focus-metavariable may point to the context arg in a multi-line call),
    # stopping at function boundaries so neighboring handlers never bleed in.
    any_re = _JS_RENDER_ANY_RE if is_js else _PY_RENDER_ANY_RE
    call_start_idx: int | None = None
    call_start_match: re.Match[str] | None = None
    floor_idx = max(0, sink_line - 8)
    ceiling_idx = min(len(lines), sink_line + 8)
    candidate_indices = list(range(sink_line - 1, floor_idx - 1, -1)) + list(
        range(sink_line, ceiling_idx)
    )
    for idx in candidate_indices:
        line_txt = lines[idx]
        found_match = any_re.search(line_txt)
        if found_match is not None:
            boundary_start = min(idx, sink_line - 1)
            boundary_end = max(idx, sink_line - 1)
            if any(
                lines[boundary_idx].lstrip().startswith(("def ", "async def ", "function "))
                for boundary_idx in range(boundary_start + 1, boundary_end + 1)
            ):
                continue
            call_start_idx = idx
            call_start_match = found_match
            break

    if call_start_idx is None or call_start_match is None:
        return False, None

    window = "\n".join(lines[call_start_idx : min(len(lines), sink_line + 3)])
    lit_re = _JS_RENDER_LITERAL_RE if is_js else _PY_RENDER_LITERAL_RE
    match = lit_re.match(window[call_start_match.start() :])
    if match is None:
        # Dynamic/non-literal template render call fails closed (keep finding).
        return False, None

    tpl_name = match.group(2)
    tpl_rel = _find_template_rel_path(resolved_root, tpl_name, is_js=is_js, source_file=src_file)
    if tpl_rel is None:
        return False, None

    tpl_text = read_repo_text_safe(
        resolved_root,
        tpl_rel,
        max_bytes=_MAX_TEMPLATE_BYTES,
        check_exposure=False,
    )
    if tpl_text is None:
        return False, None

    if _has_unescaped_directive(tpl_text, Path(tpl_rel).suffix):
        return False, None
    return True, SAFE_ESCAPED_TEMPLATE_REASON


__all__ = ["SAFE_ESCAPED_TEMPLATE_REASON", "check_template_render_safety"]
