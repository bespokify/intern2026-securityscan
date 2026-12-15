"""Contract tests for allowlisted CRLF and Code Injection Nuclei templates and Tactics."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from mcp_servers.websec_tools.validation.nuclei import validate_allowlisted_template
from websecuritycheck.tactic_planning.stage_a.models import TacticDocument

REPO_ROOT = Path(__file__).resolve().parents[2]
NUCLEI_DIR = REPO_ROOT / "config" / "nuclei_templates"


def test_crlf_and_code_eval_templates_are_allowlisted_and_valid() -> None:
    allowlist = json.loads((NUCLEI_DIR / "allowlist.json").read_text(encoding="utf-8"))
    templates = allowlist["templates"]

    for ref, expected_id in (
        ("tpl-safe-crlf-header-check", "safe-crlf-header-check"),
        ("tpl-safe-code-eval-check", "safe-code-eval-check"),
    ):
        assert ref in templates
        entry = templates[ref]
        assert entry["template_id"] == expected_id
        tpl_path = NUCLEI_DIR / entry["file"]
        assert tpl_path.is_file()
        tpl_id, validated = validate_allowlisted_template(tpl_path, allowlist_root=NUCLEI_DIR)
        assert tpl_id == expected_id
        assert validated == tpl_path.resolve()


def test_crlf_and_code_injection_tactics_conform_to_schema() -> None:
    for rel_path, expected_id, expected_vuln in (
        ("tactics/crlf/crlf_testing.yaml", "TACTIC-CRLF-001", "CRLF_INJECTION"),
        (
            "tactics/code_injection/code_injection_testing.yaml",
            "TACTIC-CODE-INJ-001",
            "CODE_INJECTION",
        ),
    ):
        raw = yaml.safe_load((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
        doc = TacticDocument.model_validate(raw)
        assert doc.tactic_id == expected_id
        assert doc.scope.vulnerability == expected_vuln
