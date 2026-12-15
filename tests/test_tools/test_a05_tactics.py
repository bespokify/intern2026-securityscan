"""Contract tests for CRLF and Code Injection reference tactics (SAFE_HTTP_VERIFY)."""

from __future__ import annotations

from pathlib import Path

import yaml

from websecuritycheck.tactic_planning.stage_a.models import TacticDocument
from websecuritycheck.validation.models import SafeHttpVerifyMode

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_crlf_and_code_injection_tactics_use_safe_http_verify() -> None:
    assert SafeHttpVerifyMode.CRLF_HEADER_INJECTION == "CRLF_HEADER_INJECTION"
    assert SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC == "CODE_EVAL_ARITHMETIC"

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
        cap_ids = {cap.id for cap in doc.capabilities}
        assert "HTTP_REQUEST" in cap_ids
        assert "SAFE_HTTP_VERIFY" in cap_ids
