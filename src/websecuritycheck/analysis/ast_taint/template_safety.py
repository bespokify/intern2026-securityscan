"""Bounded, repo-jailed template unescaped-directive safety gate for XSS render sinks."""

from __future__ import annotations

import re
from pathlib import Path

from ..opengrep_adapter import _IGNORED_DIRS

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
_DJANGO_UNESCAPED_RE = re.compile(
    r"\{\{[^}]*\|\s*safe\b|\{%\s*autoescape\s+off\s*%\}|"
    r"<script\b[^>]*>(?:(?!</script>)[\s\S])*\{\{[^}]+\}\}",
    re.IGNORECASE,
)
_MAX_TEMPLATE_BYTES = 512 * 1024


def _is_jailed_file(repo_root: Path, candidate: Path) -> bool:
    try:
        resolved_root = repo_root.resolve()
        resolved_cand = candidate.resolve()
        return resolved_cand.is_file() and resolved_cand.is_relative_to(resolved_root)
    except OSError:
        return False


def _find_template_file(
    repo_root: Path,
    raw_name: str,
    *,
    is_js: bool,
    source_file: Path | None = None,
) -> Path | None:
    cleaned = raw_name.strip().lstrip("/")
    if not cleaned or ".." in Path(cleaned).parts or "\\" in cleaned:
        return None

    direct_candidates: list[Path] = []
    if is_js:
        names = [cleaned] if cleaned.endswith(".ejs") else [f"{cleaned}.ejs", cleaned]
        if source_file is not None:
            resolved_root = repo_root.resolve()
            for anc in source_file.resolve().parents:
                for nm in names:
                    direct_candidates.append(anc / "views" / nm)
                if anc == resolved_root:
                    break
        for nm in names:
            direct_candidates.append(repo_root / "views" / nm)
            direct_candidates.append(repo_root / nm)
    else:
        if source_file is not None:
            resolved_root = repo_root.resolve()
            for anc in source_file.resolve().parents:
                direct_candidates.append(anc / "templates" / cleaned)
                if anc == resolved_root:
                    break
        direct_candidates.append(repo_root / "templates" / cleaned)
        direct_candidates.append(repo_root / cleaned)

    for cand in direct_candidates:
        if _is_jailed_file(repo_root, cand):
            return cand

    suffixes = (
        (f"/{cleaned}.ejs", f"/{cleaned}")
        if is_js and not cleaned.endswith(".ejs")
        else (f"/{cleaned}",)
    )
    for cand in sorted(repo_root.rglob("*")):
        if not cand.is_file():
            continue
        try:
            rel = cand.relative_to(repo_root)
        except ValueError:
            continue
        if any(part in _IGNORED_DIRS for part in rel.parts):
            continue
        rel_posix = "/" + rel.as_posix()
        if any(rel_posix.endswith(suf) for suf in suffixes) and _is_jailed_file(repo_root, cand):
            return cand

    return None


def check_template_render_safety(
    repo_root: Path,
    file_path: str,
    sink_line: int,
) -> tuple[bool, str | None]:
    """Return ``(True, SAFE_ESCAPED_TEMPLATE)`` if ``sink_line`` is an escaped template render.

    Non-template sinks (e.g. ``res.send``, ``HttpResponse``, ``innerHTML``) return
    ``(False, None)`` untouched. Template renders (Express ``res.render(...)`` or
    Django ``render(request, ...)``) fail closed as ``SAFE_ESCAPED_TEMPLATE`` unless
    the resolved in-repo template file explicitly contains an unescaped directive
    (``<%-`` for EJS; ``|safe`` or ``{% autoescape off %}`` for Django HTML).
    """
    src_file = repo_root / file_path
    if not _is_jailed_file(repo_root, src_file):
        return False, None

    suffix = src_file.suffix.lower()
    is_js = suffix in {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
    is_py = suffix == ".py"
    if not (is_js or is_py):
        return False, None

    try:
        lines = src_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False, None
    if sink_line < 1 or sink_line > len(lines):
        return False, None

    # Locate the enclosing render(...) call at or immediately above sink_line
    # (Opengrep focus-metavariable may point to the context arg in a multi-line call),
    # stopping at function boundaries so neighboring handlers never bleed in.
    any_re = _JS_RENDER_ANY_RE if is_js else _PY_RENDER_ANY_RE
    call_start_idx: int | None = None
    floor_idx = max(0, sink_line - 8)
    ceiling_idx = min(len(lines), sink_line + 8)
    candidate_indices = list(range(sink_line - 1, floor_idx - 1, -1)) + list(
        range(sink_line, ceiling_idx)
    )
    for idx in candidate_indices:
        line_txt = lines[idx]
        if any_re.search(line_txt) is not None:
            boundary_start = min(idx, sink_line - 1)
            boundary_end = max(idx, sink_line - 1)
            if any(
                lines[boundary_idx].lstrip().startswith(("def ", "async def ", "function "))
                for boundary_idx in range(boundary_start + 1, boundary_end + 1)
            ):
                continue
            call_start_idx = idx
            break

    if call_start_idx is None:
        return False, None

    window = "\n".join(lines[call_start_idx : min(len(lines), sink_line + 3)])
    lit_re = _JS_RENDER_LITERAL_RE if is_js else _PY_RENDER_LITERAL_RE
    match = lit_re.search(window)
    if match is None:
        # Dynamic/non-literal template render call fails closed to avoid FPs.
        return True, SAFE_ESCAPED_TEMPLATE_REASON

    tpl_name = match.group(2)
    tpl_path = _find_template_file(repo_root, tpl_name, is_js=is_js, source_file=src_file)
    if tpl_path is None:
        return True, SAFE_ESCAPED_TEMPLATE_REASON

    try:
        if tpl_path.stat().st_size > _MAX_TEMPLATE_BYTES:
            return True, SAFE_ESCAPED_TEMPLATE_REASON
        tpl_text = tpl_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return True, SAFE_ESCAPED_TEMPLATE_REASON

    unescaped_re = _EJS_UNESCAPED_RE if is_js else _DJANGO_UNESCAPED_RE
    if unescaped_re.search(tpl_text):
        return False, None
    return True, SAFE_ESCAPED_TEMPLATE_REASON


__all__ = ["SAFE_ESCAPED_TEMPLATE_REASON", "check_template_render_safety"]
