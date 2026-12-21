"""Finding suppression (.websecignore, inline comments) and --baseline diffing (Stage 1)."""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path

from websecuritycheck.analysis.repo_fs import (
    has_symlink_or_junction_component,
    is_symlink_or_junction,
)
from websecuritycheck.results.unified import UnifiedFinding

_INLINE_IGNORE_RE = re.compile(
    r"(?:#|//)\s*websec\s*:\s*ignore\s*\[\s*([^\]]+)\s*\]",
    re.IGNORECASE,
)

_MAX_WEBSECIGNORE_BYTES = 512 * 1024
_MAX_SOURCE_FILE_BYTES = 512 * 1024
_MAX_IGNORE_PATTERNS = 500
_MAX_PATTERN_LENGTH = 256
_MAX_LINE_CACHE_ENTRIES = 128
_MAX_BASELINE_BYTES = 10 * 1024 * 1024


def _glob_match(text: str, pattern: str) -> bool:
    """Iterative two-pointer wildcard matcher ('*' and '?') without exponential backtracking."""
    ti = 0
    pi = 0
    star_idx = -1
    match_idx = 0
    t_len = len(text)
    p_len = len(pattern)
    while ti < t_len:
        if pi < p_len and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            ti += 1
            pi += 1
        elif pi < p_len and pattern[pi] == "*":
            while pi + 1 < p_len and pattern[pi + 1] == "*":
                pi += 1
            star_idx = pi
            match_idx = ti
            pi += 1
        elif star_idx != -1:
            pi = star_idx + 1
            match_idx += 1
            ti = match_idx
        else:
            return False
    while pi < p_len and pattern[pi] == "*":
        pi += 1
    return pi == p_len


def load_websecignore(source_dir: str | Path) -> tuple[str, ...]:
    """Load glob patterns from ``<source_dir>/.websecignore`` if it exists."""
    root = Path(source_dir)
    if is_symlink_or_junction(root):
        return ()
    ignore_file = root / ".websecignore"
    try:
        if is_symlink_or_junction(ignore_file) or not ignore_file.is_file():
            return ()
        if ignore_file.stat().st_size > _MAX_WEBSECIGNORE_BYTES:
            return ()
        raw_content = ignore_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ()
    patterns: list[str] = []
    for raw_line in raw_content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        norm = line.replace("\\", "/")
        if len(norm) > _MAX_PATTERN_LENGTH:
            continue
        patterns.append(norm)
        if len(patterns) >= _MAX_IGNORE_PATTERNS:
            break
    return tuple(patterns)


def _strip_rel_prefix(value: str) -> str:
    norm = value.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def matches_websecignore(file_path: str | None, patterns: Sequence[str]) -> bool:
    """Return True if ``file_path`` matches any ``.websecignore`` glob or directory prefix."""
    if not file_path or not patterns:
        return False
    norm = _strip_rel_prefix(file_path)
    basename = norm.rsplit("/", 1)[-1]
    for raw in patterns[:_MAX_IGNORE_PATTERNS]:
        pat = _strip_rel_prefix(raw.strip())
        if not pat or len(pat) > _MAX_PATTERN_LENGTH:
            continue
        if pat.endswith("/"):
            prefix = pat.rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if pat.endswith("/**"):
            prefix = pat[:-3].rstrip("/")
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        if _glob_match(norm, pat) or _glob_match(basename, pat):
            return True
    return False


def _read_source_lines(source_dir: Path, file_path: str) -> list[str] | None:
    try:
        if is_symlink_or_junction(source_dir):
            return None
        root = source_dir.resolve()
        raw_candidate = root / file_path
        if has_symlink_or_junction_component(raw_candidate, stop_at=root):
            return None
        candidate = raw_candidate.resolve()
        if root not in candidate.parents and candidate != root:
            return None
        if is_symlink_or_junction(candidate) or not candidate.is_file():
            return None
        if candidate.stat().st_size > _MAX_SOURCE_FILE_BYTES:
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
            if len(_line_cache) >= _MAX_LINE_CACHE_ENTRIES:
                oldest_key = next(iter(_line_cache))
                del _line_cache[oldest_key]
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
    allow_blocker_suppression: bool = False,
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
        if item.is_deploy_blocker and not allow_blocker_suppression:
            kept.append(item)
            continue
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


def _record_baseline_entry(entries: dict[str, str], finding_id: str, tier: str) -> None:
    if tier == "CONFIRMED" or entries.get(finding_id) != "CONFIRMED":
        entries[finding_id] = tier


def _parse_baseline_finding_dict(item: object, path: Path) -> tuple[str, str]:
    if not isinstance(item, dict):
        raise ValueError(f"Baseline finding entry must be an object in {path}")
    raw_id = item.get("finding_id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError(f"Baseline finding entry missing non-empty 'finding_id' in {path}")
    confidence = str(item.get("confidence") or "").strip().upper()
    is_blocker = item.get("is_deploy_blocker") is True
    tier = "CONFIRMED" if (confidence == "CONFIRMED" or is_blocker) else "POTENTIAL"
    return raw_id.strip(), tier


def load_baseline_entries(baseline_path: str | Path) -> dict[str, str]:
    """Load tier-aware baseline entries mapping ``finding_id -> max_allowed_tier``."""
    path = Path(baseline_path)
    if not path.is_file():
        raise ValueError(f"Baseline file does not exist: {path}")
    try:
        if path.stat().st_size > _MAX_BASELINE_BYTES:
            raise ValueError(
                f"Baseline file exceeds size cap ({_MAX_BASELINE_BYTES} bytes): {path}"
            )
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Failed to read baseline file {path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise ValueError(f"Baseline file is not valid UTF-8 {path}: {exc}") from exc
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid baseline JSON in {path}: {exc}") from exc

    entries: dict[str, str] = {}
    if isinstance(data, list):
        for entry in data:
            if isinstance(entry, str):
                if not entry.strip():
                    raise ValueError(f"Baseline contains blank finding_id in {path}")
                _record_baseline_entry(entries, entry.strip(), "POTENTIAL")
            elif isinstance(entry, dict):
                fid, tier = _parse_baseline_finding_dict(entry, path)
                _record_baseline_entry(entries, fid, tier)
            else:
                raise ValueError(f"Unsupported baseline list entry in {path}")
    elif isinstance(data, dict):
        has_findings = "findings" in data
        has_finding_ids = "finding_ids" in data
        if not has_findings and not has_finding_ids:
            raise ValueError(
                f"Baseline object must contain 'findings' or 'finding_ids' in {path}"
            )
        if has_findings:
            findings_val = data["findings"]
            if not isinstance(findings_val, list):
                raise ValueError(f"Baseline 'findings' must be a list in {path}")
            for item in findings_val:
                fid, tier = _parse_baseline_finding_dict(item, path)
                _record_baseline_entry(entries, fid, tier)
        if has_finding_ids:
            finding_ids_val = data["finding_ids"]
            if not isinstance(finding_ids_val, list):
                raise ValueError(f"Baseline 'finding_ids' must be a list in {path}")
            for raw_id in finding_ids_val:
                if not isinstance(raw_id, str) or not raw_id.strip():
                    raise ValueError(
                        f"Baseline 'finding_ids' entries must be non-empty strings in {path}"
                    )
                _record_baseline_entry(entries, raw_id.strip(), "POTENTIAL")
    else:
        raise ValueError(f"Unsupported baseline JSON structure in {path}")

    return entries


def load_baseline_finding_ids(baseline_path: str | Path) -> frozenset[str]:
    """Load known ``finding_id`` values from a previous report JSON or baseline ID list."""
    return frozenset(load_baseline_entries(baseline_path).keys())


def filter_baseline_findings(
    findings: Sequence[UnifiedFinding],
    baseline: Mapping[str, str] | Collection[str],
) -> tuple[tuple[UnifiedFinding, ...], int]:
    """Exclude baseline findings without allowing POTENTIAL entries to suppress blockers."""
    if isinstance(baseline, (str, bytes)):
        raise TypeError("baseline must be a Mapping or Collection of finding IDs, not str/bytes")
    if not baseline:
        return tuple(findings), 0
    is_mapping = isinstance(baseline, Mapping)
    kept: list[UnifiedFinding] = []
    for item in findings:
        if is_mapping:
            tier = baseline.get(item.finding_id)
            if tier is None:
                kept.append(item)
                continue
            tier_norm = str(tier).strip().upper()
            if tier_norm == "CONFIRMED":
                continue
        else:
            if item.finding_id not in baseline:
                kept.append(item)
                continue
        # Legacy string-only or POTENTIAL-tier baseline entry: never drop confirmed/blocker.
        if item.confidence == "CONFIRMED" or item.is_deploy_blocker:
            kept.append(item)
    return tuple(kept), len(findings) - len(kept)


__all__ = [
    "apply_ignore_rules",
    "filter_baseline_findings",
    "has_inline_ignore",
    "load_baseline_entries",
    "load_baseline_finding_ids",
    "load_websecignore",
    "matches_websecignore",
]
