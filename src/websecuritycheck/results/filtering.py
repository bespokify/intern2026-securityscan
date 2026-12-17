"""Finding suppression (.websecignore, inline comments) and --baseline diffing (Stage 1)."""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path

from websecuritycheck.results.unified import UnifiedFinding

_INLINE_IGNORE_RE = re.compile(
    r"(?:#|//)\s*websec\s*:\s*ignore\s*\[\s*([^\]]+)\s*\]",
    re.IGNORECASE,
)


def load_websecignore(source_dir: str | Path) -> tuple[str, ...]:
    """Load glob patterns from ``<source_dir>/.websecignore`` if it exists."""
    ignore_file = Path(source_dir) / ".websecignore"
    if not ignore_file.is_file():
        return ()
    patterns: list[str] = []
    for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        patterns.append(line.replace("\\", "/"))
    return tuple(patterns)


def matches_websecignore(file_path: str | None, patterns: Sequence[str]) -> bool:
    """Return True if ``file_path`` matches any ``.websecignore`` glob or directory prefix."""
    if not file_path or not patterns:
        return False
    norm = file_path.replace("\\", "/").lstrip("./")
    basename = norm.rsplit("/", 1)[-1]
    for raw in patterns:
        pat = raw.strip().replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat.endswith("/"):
            prefix = pat.rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(basename, pat):
            return True
    return False


def _read_source_lines(source_dir: Path, file_path: str) -> list[str] | None:
    try:
        root = source_dir.resolve()
        candidate = (root / file_path).resolve()
        if root not in candidate.parents and candidate != root:
            return None
        if not candidate.is_file():
            return None
        return candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def has_inline_ignore(
    source_dir: Path | None,
    file_path: str | None,
    line: int | None,
    rule_ids: Sequence[str],
    *,
    _line_cache: dict[str, list[str] | None] | None = None,
) -> bool:
    """Check if ``file_path:line`` (or preceding comment line) has ``# websec: ignore[RULE]``."""
    if source_dir is None or not file_path or line is None or line < 1:
        return False
    if _line_cache is not None and file_path in _line_cache:
        lines = _line_cache[file_path]
    else:
        lines = _read_source_lines(source_dir, file_path)
        if _line_cache is not None:
            _line_cache[file_path] = lines
    if not lines or line > len(lines):
        return False

    targets = {r.strip().upper() for r in rule_ids if r and r.strip()}
    candidate_lines = [lines[line - 1]]
    if line >= 2:
        prev = lines[line - 2].strip()
        if prev.startswith(("#", "//")):
            candidate_lines.append(prev)

    for text in candidate_lines:
        for match in _INLINE_IGNORE_RE.finditer(text):
            tokens = {tok.strip().upper() for tok in match.group(1).split(",") if tok.strip()}
            if "*" in tokens or "ALL" in tokens or bool(tokens & targets):
                return True
    return False


def apply_ignore_rules(
    findings: Sequence[UnifiedFinding],
    *,
    source_dir: str | Path | None = None,
    ignore_patterns: Sequence[str] | None = None,
) -> tuple[tuple[UnifiedFinding, ...], int]:
    """Filter findings matching ``.websecignore`` or inline ``# websec: ignore[RULE_ID]``."""
    root = Path(source_dir) if source_dir is not None else None
    patterns: tuple[str, ...] = (
        tuple(ignore_patterns)
        if ignore_patterns is not None
        else (load_websecignore(root) if root is not None else ())
    )
    line_cache: dict[str, list[str] | None] = {}
    kept: list[UnifiedFinding] = []
    suppressed = 0

    for item in findings:
        if matches_websecignore(item.file_path, patterns):
            suppressed += 1
            continue
        rule_candidates = [item.rule_id, item.category, item.cwe_id]
        if has_inline_ignore(
            root,
            item.file_path,
            item.line,
            rule_candidates,
            _line_cache=line_cache,
        ):
            suppressed += 1
            continue
        kept.append(item)

    return tuple(kept), suppressed


def load_baseline_finding_ids(baseline_path: str | Path) -> frozenset[str]:
    """Load known ``finding_id`` values from a previous report JSON or baseline ID list."""
    path = Path(baseline_path)
    if not path.is_file():
        raise ValueError(f"Baseline file does not exist: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid baseline JSON in {path}: {exc}") from exc

    ids: set[str] = set()
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, str) and entry.strip():
                ids.add(entry.strip())
            elif isinstance(entry, dict) and isinstance(entry.get("finding_id"), str):
                ids.add(entry["finding_id"].strip())
    elif isinstance(data, dict):
        for item in data.get("findings", []):
            if isinstance(item, dict) and isinstance(item.get("finding_id"), str):
                ids.add(item["finding_id"].strip())
        for raw_id in data.get("finding_ids", []):
            if isinstance(raw_id, str) and raw_id.strip():
                ids.add(raw_id.strip())
    else:
        raise ValueError(f"Unsupported baseline JSON structure in {path}")

    return frozenset(ids)


def filter_baseline_findings(
    findings: Sequence[UnifiedFinding],
    baseline_ids: AbstractSet[str],
) -> tuple[tuple[UnifiedFinding, ...], int]:
    """Exclude findings already present in ``baseline_ids`` (report only new findings)."""
    if not baseline_ids:
        return tuple(findings), 0
    kept = [f for f in findings if f.finding_id not in baseline_ids]
    return tuple(kept), len(findings) - len(kept)


__all__ = [
    "apply_ignore_rules",
    "filter_baseline_findings",
    "has_inline_ignore",
    "load_baseline_finding_ids",
    "load_websecignore",
    "matches_websecignore",
]
