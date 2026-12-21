"""Deterministic regex + Shannon entropy secrets scanner with hard masking."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Literal

from websecuritycheck.analysis.repo_fs import (
    IGNORED_DIRS,
    is_symlink_or_junction,
    iter_repo_files,
    read_repo_bytes_safe,
)
from websecuritycheck.policy.redaction import redact_text

from .models import SecretFindingRecord, SecretScanResult

_TEST_OR_EXAMPLE_TOKENS = (
    "test",
    "tests",
    "__tests__",
    "spec",
    "fixture",
    "fixtures",
    "mock",
    "mocks",
    "example",
    "sample",
    "demo",
)

_PLACEHOLDER_MARKERS = (
    "changeme",
    "change_me",
    "change-me",
    "changethis",
    "change_this",
    "change-this",
    "your_api_key",
    "your-api-key",
    "replace_me",
    "placeholder",
    "example_token",
    "dummy",
    "fake_secret",
    "insert_here",
    "todo",
    "xxxxxxxx",
    "12345678",
)

_SKIP_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".ico",
        ".svg",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".pyc",
        ".so",
        ".dll",
        ".exe",
        ".lock",
    }
)

_RuleTuple = tuple[str, re.Pattern[str], Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"], float, int]

_SECRET_RULES: tuple[_RuleTuple, ...] = (
    (
        "aws_access_key_id",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "HIGH",
        3.0,
        1,
    ),
    (
        "github_token",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"),
        "CRITICAL",
        3.5,
        1,
    ),
    (
        "stripe_live_key",
        re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
        "CRITICAL",
        3.2,
        1,
    ),
    (
        "pem_private_key",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)"),
        "CRITICAL",
        0.0,
        1,
    ),
    (
        "db_connection_uri_credentials",
        re.compile(
            r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis)://[^/\s:@\"']+:"
            r"([^/\s@\"']{6,})@[^/\s\"']+",
            re.IGNORECASE,
        ),
        "CRITICAL",
        2.5,
        1,
    ),
    (
        "generic_high_entropy_secret",
        re.compile(
            r"""(?i)\b[A-Za-z0-9_]*(?:api[_-]?key|secret[_-]?key|jwt[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?token)\b"""
            r"""\s*[:=]\s*["']?([A-Za-z0-9_\-+/=]{20,})["']?"""
        ),
        "HIGH",
        3.8,
        1,
    ),
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(
        -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values()),
        2,
    )


_ENV_INTERPOLATION_RE = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_:-]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{\s*[A-Za-z_][A-Za-z0-9_.]*\s*\}\})$"
)


def _is_placeholder(value: str) -> bool:
    stripped = value.strip()
    if _ENV_INTERPOLATION_RE.match(stripped):
        return True
    low = stripped.casefold()
    if any(marker in low for marker in _PLACEHOLDER_MARKERS):
        return True
    return len(set(stripped)) <= 2


def _is_test_or_example_path(rel_posix: str) -> bool:
    parts = [p.casefold() for p in Path(rel_posix).parts]
    name = parts[-1] if parts else ""
    if name.endswith((".example", ".sample", ".template")):
        return True
    if any(tok in name for tok in ("example", "sample", "mock", "fixture")):
        return True
    return any(part in _TEST_OR_EXAMPLE_TOKENS for part in parts[:-1])


def _mask_secret(raw: str, detector_id: str) -> str:
    if detector_id == "pem_private_key":
        return f"{raw}****"
    if len(raw) < 20:
        return "****"
    return f"{raw[:2]}****{raw[-2:]}"


_PEM_BEGIN_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
_PEM_INLINE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 _-]+ KEY-----[\s\S]*?(?:-----END [A-Z0-9 _-]+ KEY-----|$)",
    re.IGNORECASE,
)


def _collect_pem_body_line_indices(lines: list[str]) -> frozenset[int]:
    body_indices: set[int] = set()
    in_pem = False
    for idx, line in enumerate(lines):
        if _PEM_BEGIN_RE.search(line):
            in_pem = not bool(_PEM_END_RE.search(line))
            continue
        if in_pem:
            if _PEM_END_RE.search(line):
                in_pem = False
            else:
                body_indices.add(idx)
    return frozenset(body_indices)


def _build_redacted_context(
    lines: list[str],
    line_idx: int,
    raw_secrets_in_file: list[str],
    pem_body_lines: frozenset[int],
) -> tuple[str, ...]:
    start = max(0, line_idx - 1)
    end = min(len(lines), line_idx + 2)
    out: list[str] = []
    for idx in range(start, end):
        if idx in pem_body_lines:
            out.append(f"{idx + 1}: [REDACTED_PEM_BODY]")
            continue
        text = lines[idx]
        if _PEM_INLINE_RE.search(text):
            text = _PEM_INLINE_RE.sub("[REDACTED_PEM_BODY]", text)
        if _PEM_BEGIN_RE.search(text) and "\\n" in text:
            text = _PEM_BEGIN_RE.sub("[REDACTED_PEM_BODY]", text)
            text = text.split("\\n", 1)[0] + "\\n[REDACTED_PEM_BODY]"
        for secret in raw_secrets_in_file:
            if secret and secret in text:
                text = text.replace(secret, f"[REDACTED_SECRET_LEN_{len(secret)}]")
        out.append(f"{idx + 1}: {redact_text(text, max_chars=240)}")
    return tuple(out)


def scan_repository_secrets(
    repo_root: str | Path,
    *,
    max_file_bytes: int = 512_000,
) -> SecretScanResult:
    """Scan a local repository for leaked secrets with hard masking (Contract A)."""
    raw_root = Path(repo_root)
    if is_symlink_or_junction(raw_root):
        return SecretScanResult()
    root = raw_root.resolve()
    if not root.is_dir():
        return SecretScanResult()

    findings: list[SecretFindingRecord] = []
    files_scanned = 0
    skipped_files = 0
    seq = 0

    for file_path in iter_repo_files(root, skip_dirs=IGNORED_DIRS):
        try:
            rel = file_path.relative_to(root)
        except ValueError:
            continue
        if file_path.suffix.lower() in _SKIP_EXTENSIONS:
            skipped_files += 1
            continue
        # Secrets scanner must inspect .env/.env.* and key files inside the repo.
        raw_bytes = read_repo_bytes_safe(
            root, rel, max_bytes=max_file_bytes, check_exposure=False
        )
        if raw_bytes is None or len(raw_bytes) == 0:
            skipped_files += 1
            continue
        if b"\x00" in raw_bytes[:4096]:
            skipped_files += 1
            continue

        text = raw_bytes.decode("utf-8", errors="replace")
        files_scanned += 1
        rel_posix = rel.as_posix()
        lines = text.splitlines()
        is_test_path = _is_test_or_example_path(rel_posix)

        # Collect all matched raw secrets in this file first so context lines never leak neighbors.
        file_matches: list[
            tuple[int, str, str, Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"], float]
        ] = []
        seen_line_detector: set[tuple[int, str, str]] = set()
        raw_secrets_in_file: list[str] = []
        pem_body_lines = _collect_pem_body_line_indices(lines)

        for line_idx, line_text in enumerate(lines):
            for detector_id, pattern, severity, min_entropy, group_idx in _SECRET_RULES:
                for match in pattern.finditer(line_text):
                    secret_val = match.group(group_idx)
                    if not secret_val or _is_placeholder(secret_val):
                        continue
                    ent = _shannon_entropy(secret_val)
                    if ent < min_entropy:
                        continue
                    key = (line_idx, detector_id, secret_val)
                    if key in seen_line_detector:
                        continue
                    seen_line_detector.add(key)
                    raw_secrets_in_file.append(secret_val)
                    file_matches.append((line_idx, detector_id, secret_val, severity, ent))

        # Sort longer secrets first so partial substrings don't break masking.
        raw_secrets_sorted = sorted(set(raw_secrets_in_file), key=len, reverse=True)

        for line_idx, detector_id, secret_val, severity, ent in file_matches:
            seq += 1
            findings.append(
                SecretFindingRecord(
                    secret_id=f"SEC-{seq:03d}",
                    detector_id=detector_id,
                    file_path=rel_posix,
                    line=line_idx + 1,
                    masked_preview=_mask_secret(secret_val, detector_id),
                    entropy=ent,
                    is_test_or_example_path=is_test_path,
                    redacted_context_lines=_build_redacted_context(
                        lines, line_idx, raw_secrets_sorted, pem_body_lines
                    ),
                    severity=severity,
                )
            )

    return SecretScanResult(
        findings=tuple(findings),
        files_scanned=files_scanned,
        skipped_files=skipped_files,
    )


__all__ = ["scan_repository_secrets"]
