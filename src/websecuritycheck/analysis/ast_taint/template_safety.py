"""Bounded, repo-jailed template unescaped-directive safety gate for XSS render sinks."""

from __future__ import annotations

import re
from pathlib import Path

from ..opengrep_adapter import _IGNORED_DIRS

SAFE_ESCAPED_TEMPLATE_REASON = "SAFE_ESCAPED_TEMPLATE"

_JS_RENDER_CALL_RE = re.compile(
    r"\.\s*render\s*\(\s*(['\"`])([^'\"`\r\n]{1,200})\1",
)
_PY_RENDER_CALL_RE = re.compile(
    r"(?<![A-Za-z0-9_.])render\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*(['\"])([^'\"\r\n]{1,200})\1",
)
_EJS_UNESCAPED_RE = re.compile(r"<%-")
_DJANGO_UNESCAPED_RE = re.compile(
    r"\{\{[^}]*\|\s*safe\b|\{%\s*autoescape\s+off\s*%\}",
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


def _find_template_file(repo_root: Path, raw_name: str, *, is_js: bool) -> Path | None:
    cleaned = raw_name.strip().lstrip("/")
    if not cleaned or ".." in Path(cleaned).parts or "\\" in cleaned:
        return None

    direct_candidates: list[Path] = []
    if is_js:
        names = [cleaned] if cleaned.endswith(".ejs") else [f"{cleaned}.ejs", cleaned]
        for nm in names:
            direct_candidates.append(repo_root / "views" / nm)
            direct_candidates.append(repo_root / nm)
    else:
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

    # Inspect a small window around sink_line to cover multi-line render(...) calls.
    window = "\n".join(lines[max(0, sink_line - 1) : min(len(lines), sink_line + 3)])
    match = _JS_RENDER_CALL_RE.search(window) if is_js else _PY_RENDER_CALL_RE.search(window)
    if match is None:
        return False, None

    tpl_name = match.group(2)
    tpl_path = _find_template_file(repo_root, tpl_name, is_js=is_js)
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
