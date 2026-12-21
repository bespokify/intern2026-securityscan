"""YAML and JSON misconfiguration rules using bounded safe loaders."""

from __future__ import annotations

import re
from typing import Any

import yaml

from websecuritycheck.analysis.repo_fs import safe_json_loads, safe_yaml_load
from websecuritycheck.policy.redaction import redact_text

from .models import MisconfigAuditRecord

_YAML_DEBUG_LINE_RE = re.compile(
    r"""^\s*(?:-\s*)?["']?debug["']?\s*:\s*true(?:\s|$)""", re.IGNORECASE
)
_JSON_DEBUG_LINE_RE = re.compile(r"""["']debug["']\s*:\s*true\b""", re.IGNORECASE)


def _mapping_has_debug_true(obj: Any, *, max_depth: int = 32) -> bool:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            continue
        if isinstance(current, dict):
            for k, v in current.items():
                if isinstance(k, str) and k.casefold() in {
                    "scripts",
                    "dependencies",
                    "devdependencies",
                }:
                    continue
                if isinstance(k, str) and k.casefold() == "debug" and v is True:
                    return True
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))
    return False


def _audit_yaml_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    """Audit a YAML config file for ``debug: true``."""
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    try:
        parsed = safe_yaml_load(text)
    except yaml.YAMLError:
        return findings, seq
    if not _mapping_has_debug_true(parsed):
        return findings, seq

    line_no = 1
    excerpt = "debug: true"
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _YAML_DEBUG_LINE_RE.match(line):
            line_no = idx
            excerpt = stripped
            break

    seq += 1
    findings.append(
        MisconfigAuditRecord(
            audit_id=f"MIS-{seq:03d}",
            category="DEBUG_MODE_ENABLED",
            severity="MEDIUM",
            source="STATIC_CONFIG",
            title="YAML configuration enables debug: true",
            detail="Debug mode enabled in configuration exposes internal diagnostics.",
            target_or_file=rel_posix,
            line=line_no,
            evidence_excerpt=redact_text(excerpt, max_chars=240),
            is_deploy_blocker=False,
        )
    )
    return findings, seq


def _audit_json_file(
    rel_posix: str, text: str, seq_start: int
) -> tuple[list[MisconfigAuditRecord], int]:
    """Audit a JSON config file for ``"debug": true``."""
    findings: list[MisconfigAuditRecord] = []
    seq = seq_start
    parsed = safe_json_loads(text)
    if parsed is None:
        return findings, seq
    if not _mapping_has_debug_true(parsed):
        return findings, seq

    line_no = 1
    excerpt = '{"debug": true}'
    for idx, line in enumerate(text.splitlines(), start=1):
        if _JSON_DEBUG_LINE_RE.search(line):
            line_no = idx
            excerpt = line.strip()
            break

    seq += 1
    findings.append(
        MisconfigAuditRecord(
            audit_id=f"MIS-{seq:03d}",
            category="DEBUG_MODE_ENABLED",
            severity="MEDIUM",
            source="STATIC_CONFIG",
            title="JSON configuration enables debug: true",
            detail="Debug mode enabled in configuration exposes internal diagnostics.",
            target_or_file=rel_posix,
            line=line_no,
            evidence_excerpt=redact_text(excerpt, max_chars=240),
            is_deploy_blocker=False,
        )
    )
    return findings, seq


__all__ = ["_audit_json_file", "_audit_yaml_file"]
