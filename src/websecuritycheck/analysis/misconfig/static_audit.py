"""Static App & API misconfiguration auditor orchestrator and compatibility re-exports."""

from __future__ import annotations

from pathlib import Path

from websecuritycheck.analysis.repo_fs import (
    IGNORED_DIRS,
    is_symlink_or_junction,
    iter_repo_files,
    read_repo_text_safe,
)

from .config_rules import _audit_json_file as _audit_json_file
from .config_rules import _audit_yaml_file as _audit_yaml_file
from .js_rules import _audit_js_file as _audit_js_file
from .models import MisconfigAuditRecord
from .python_rules import _audit_python_file as _audit_python_file

_MAX_FILE_BYTES = 512_000
_TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "fixtures", "mocks"})
_EXAMPLE_DIR_NAMES = frozenset({"examples", "example", "samples", "sample", "templates"})
_JS_SUFFIXES = frozenset({".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"})
_YAML_SUFFIXES = frozenset({".yml", ".yaml"})
_SKIPPED_CONFIG_NAMES = frozenset(
    {
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "jsconfig.json",
        "composer.json",
        "composer.lock",
        "pnpm-lock.yaml",
        "pnpm-lock.json",
        "yarn.lock",
    }
)


def _is_test_file(rel: Path) -> bool:
    parts = [p.casefold() for p in rel.parts]
    if any(p in _TEST_DIR_NAMES for p in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return name.startswith("test_") or name.endswith(
        ("_test.py", ".test.js", ".test.ts", ".spec.js", ".spec.ts")
    )


def _is_example_or_sample_config(rel: Path) -> bool:
    parts = [p.casefold() for p in rel.parts]
    if any(p in _EXAMPLE_DIR_NAMES for p in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    if name in _SKIPPED_CONFIG_NAMES or (name.startswith("tsconfig.") and name.endswith(".json")):
        return True
    return (
        ".example" in name
        or ".sample" in name
        or ".template" in name
        or name.startswith(("example", "sample"))
    )


def scan_repository_misconfigurations(repo_root: str | Path) -> tuple[MisconfigAuditRecord, ...]:
    """Run deterministic static App & API misconfiguration checks over a repository."""
    raw_root = Path(repo_root)
    if is_symlink_or_junction(raw_root):
        return ()
    root = raw_root.resolve()
    if not root.is_dir():
        return ()

    results: list[MisconfigAuditRecord] = []
    seq = 0
    for fpath in iter_repo_files(root, skip_dirs=IGNORED_DIRS):
        try:
            rel = fpath.relative_to(root)
        except ValueError:
            continue
        if _is_test_file(rel):
            continue
        suffix = fpath.suffix.lower()
        is_code = suffix == ".py" or suffix in _JS_SUFFIXES
        is_yaml = suffix in _YAML_SUFFIXES
        is_json = suffix == ".json"
        if not (is_code or is_yaml or is_json):
            continue
        if (is_yaml or is_json) and _is_example_or_sample_config(rel):
            continue
        text = read_repo_text_safe(root, rel, max_bytes=_MAX_FILE_BYTES, check_exposure=False)
        if text is None:
            continue

        rel_posix = rel.as_posix()
        if suffix == ".py":
            found, seq = _audit_python_file(rel_posix, text, seq)
        elif suffix in _JS_SUFFIXES:
            found, seq = _audit_js_file(rel_posix, text, seq)
        elif is_yaml:
            found, seq = _audit_yaml_file(rel_posix, text, seq)
        else:
            found, seq = _audit_json_file(rel_posix, text, seq)
        results.extend(found)

    return tuple(results)


__all__ = ["scan_repository_misconfigurations"]
