"""Tests for self-contained dark-hero dossier HTML/PDF injection report renderer."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from websecuritycheck.results.render_html import REPORT_CSP_META
from websecuritycheck.results.render_injection_html import write_injection_report
from websecuritycheck.validation.models import (
    SafeHttpProof,
    SafeHttpVerifyMode,
    SQLiProof,
    SQLiTechnique,
    ValidationOutcome,
    XSSProof,
)


def _sample_handoff(
    *,
    category: str,
    method: str,
    url: str,
    param: str,
    location: str,
    sink_ref: str,
    sink_kind: str,
    sink_file: str,
    sink_line: int,
    rule_id: str,
    plan_cases: list[dict] | None = None,
) -> dict:
    return {
        "hypothesis": {"category": category, "rationale": f"Flow into {sink_kind}"},
        "resolved_target": {
            "endpoint": {"method": method, "url": url},
            "input": {"parameter": param, "location": location},
            "sink": {
                "ref": sink_ref,
                "kind": sink_kind,
                "file": sink_file,
                "line": sink_line,
                "rule_id": rule_id,
            },
        },
        "plan": {
            "test_cases": plan_cases
            or [
                {
                    "test_case_id": "TC-001",
                    "capability_id": "HTTP_REQUEST",
                    "purpose": "Establish baseline",
                    "max_requests": 2,
                }
            ]
        },
    }


def _sample_result(
    *,
    outcome: ValidationOutcome | str,
    proofs: list | None = None,
    requests: int = 10,
    dbms: str | None = None,
    techniques: list[SQLiTechnique] | None = None,
    executed_ids: list[str] | None = None,
) -> SimpleNamespace:
    case_results = [
        SimpleNamespace(test_case_id=tc_id, status="EXECUTED")
        for tc_id in (executed_ids or ["TC-001"])
    ]
    return SimpleNamespace(
        outcome=outcome,
        proofs=list(proofs or []),
        case_results=case_results,
        confirmed_techniques=list(techniques or []),
        dbms_identified=dbms,
        estimated_requests_budget_used=requests,
    )


def test_write_injection_report_renders_dark_hero_dossier_and_plan_sections(
    tmp_path: Path,
) -> None:
    sqli_proof = SQLiProof(
        technique=SQLiTechnique.UNION,
        parameter_name="q",
        verification_method="union_marker_reflection",
        control_observation_refs=["art-ctl-1"],
        test_observation_refs=["art-tst-1"],
        evidence_refs=["art-evd-1"],
        redacted_payload_summary="q=1%' UNION SELECT 1,2,3-- -",
        repeatable=True,
        verified=True,
    )
    xss_proof = XSSProof(
        parameter_name="q",
        verification_method="dalfox_unencoded_reflection",
        evidence_refs=["art-xss-1"],
        redacted_payload_summary="<svg onload=alert(1)>",
        verified=True,
    )
    findings = [
        {
            "category": "SQL Injection",
            "handoff": _sample_handoff(
                category="SQL_INJECTION",
                method="GET",
                url="http://app.local:4101/api/v1/products",
                param="q",
                location="QUERY",
                sink_ref="SNK-001",
                sink_kind="SQL_QUERY",
                sink_file="src/routes/api.js",
                sink_line=25,
                rule_id="websec.js.a05.sql-injection",
                plan_cases=[
                    {
                        "test_case_id": "TC-001",
                        "capability_id": "HTTP_REQUEST",
                        "purpose": "Baseline",
                        "max_requests": 2,
                    },
                    {
                        "test_case_id": "TC-002",
                        "capability_id": "SQLI_DETECTION",
                        "technique": "UNION",
                        "purpose": "UNION check",
                        "capability_arguments": {"union_columns": 3},
                        "max_requests": 50,
                    },
                ],
            ),
            "result": _sample_result(
                outcome=ValidationOutcome.CONFIRMED,
                proofs=[sqli_proof],
                requests=52,
                dbms="SQLite",
                techniques=[SQLiTechnique.UNION],
                executed_ids=["TC-001", "TC-002"],
            ),
            "sink_code": "24 try {\n> 25 const rows = db.query(`SELECT ${q}`);",
            "rationale": "Tainted query reaches db.query",
        },
        {
            "category": "XSS",
            "handoff": _sample_handoff(
                category="XSS",
                method="GET",
                url="http://app.local:4101/api/v1/search",
                param="q",
                location="QUERY",
                sink_ref="SNK-002",
                sink_kind="HTML_OUTPUT",
                sink_file="src/routes/api.js",
                sink_line=14,
                rule_id="websec.js.a05.xss-html-output",
            ),
            "result": _sample_result(
                outcome=ValidationOutcome.CONFIRMED,
                proofs=[xss_proof],
                requests=103,
            ),
            "sink_code": "> 14 res.send(`<div>${q}</div>`);",
            "rationale": "Reflected search output",
        },
    ]
    pending = [
        {
            "category": "OS_COMMAND_INJECTION",
            "method": "GET",
            "path": "/api/v1/ping",
            "parameter": "host",
            "location": "QUERY",
            "sink_kind": "OS_COMMAND",
            "sink_file": "src/routes/api.js",
            "sink_line": 41,
            "rule_id": "websec.js.a05.cmd-injection",
            "sink_code": "> 41 exec(`echo ${host}`);",
            "confidence": "HIGH",
            "relationship": "DIRECT",
            "rationale": "Shell command interpolation",
            "reason": "No automated validator enabled",
            "status": "NOT_VALIDATED",
            "missing": ["Live command execution proof"],
        }
    ]

    out_path = tmp_path / "dossier.html"
    doc = write_injection_report(
        out_path,
        findings,
        pending=pending,
        use_llm=True,
        target="http://app.local:4101",
        generated="Dec 21, 2026 · 4:30 PM",
    )

    assert REPORT_CSP_META in doc
    assert 'class="hero"' in doc
    assert 'class="stats"' in doc
    assert '<div class="l">Confirmed vulnerable</div><div class="v">2</div>' in doc
    assert "Findings summary" in doc
    assert 'class="finding sqli"' in doc
    assert 'class="finding xss"' in doc
    assert "Verified taint flow" in doc
    assert "VULNERABLE" in doc
    assert "Proof of exploitation" in doc
    assert "TEST PLAN" in doc
    assert "Needs manual review" in doc
    assert "@media print" in doc
    assert "LLM-assisted" in doc
    assert out_path.read_text(encoding="utf-8") == doc


def test_write_injection_report_renders_multicategory_and_safe_http_proofs(
    tmp_path: Path,
) -> None:
    code_proof = SafeHttpProof(
        verify_mode=SafeHttpVerifyMode.CODE_EVAL_ARITHMETIC,
        matched_payload="137*73",
        evidence_excerpt='{"result":10001}',
        verified=True,
    )
    ssti_proof = SafeHttpProof(
        verify_mode=SafeHttpVerifyMode.SSTI_ARITHMETIC,
        matched_payload="<%= 137*73 %>",
        evidence_excerpt='{"rendered":"10001"}',
        verified=True,
    )
    findings = [
        {
            "category": "Code Injection",
            "handoff": _sample_handoff(
                category="CODE_INJECTION",
                method="POST",
                url="http://app.local:4101/api/v1/calc",
                param="expr",
                location="JSON_BODY",
                sink_ref="SNK-006",
                sink_kind="CODE_EVAL",
                sink_file="src/routes/api.js",
                sink_line=66,
                rule_id="websec.js.a05.code-injection",
            ),
            "result": _sample_result(
                outcome=ValidationOutcome.CONFIRMED,
                proofs=[code_proof],
                requests=4,
            ),
            "sink_code": "> 66 const result = eval(expr);",
            "rationale": "eval sink",
        },
        {
            "category": "SSTI",
            "handoff": _sample_handoff(
                category="SSTI",
                method="POST",
                url="http://app.local:4101/api/v1/render",
                param="template",
                location="JSON_BODY",
                sink_ref="SNK-005",
                sink_kind="TEMPLATE_RENDER",
                sink_file="src/routes/api.js",
                sink_line=55,
                rule_id="websec.js.a05.ssti",
            ),
            "result": _sample_result(
                outcome=ValidationOutcome.CONFIRMED,
                proofs=[ssti_proof],
                requests=7,
            ),
            "sink_code": "> 55 ejs.render(tpl);",
            "rationale": "ejs sink",
        },
        {
            "category": "CRLF Injection",
            "handoff": _sample_handoff(
                category="CRLF_INJECTION",
                method="GET",
                url="http://app.local:4101/api/v1/redirect",
                param="next",
                location="QUERY",
                sink_ref="SNK-008",
                sink_kind="HEADER_OUTPUT",
                sink_file="src/routes/api.js",
                sink_line=95,
                rule_id="websec.js.a05.crlf",
            ),
            "result": _sample_result(outcome=ValidationOutcome.NOT_CONFIRMED, requests=5),
            "sink_code": "> 95 res.setHeader('X-Lab-Next', nextUrl);",
            "rationale": "header sink",
        },
        {
            "category": "NoSQL Injection",
            "handoff": _sample_handoff(
                category="NOSQL_INJECTION",
                method="POST",
                url="http://app.local:4101/api/v1/users/find",
                param="username",
                location="JSON_BODY",
                sink_ref="SNK-003",
                sink_kind="NOSQL_QUERY",
                sink_file="src/routes/api.js",
                sink_line=35,
                rule_id="websec.js.a05.nosql",
            ),
            "result": _sample_result(outcome=ValidationOutcome.NOT_CONFIRMED, requests=6),
            "sink_code": "> 35 usersCollection.findOne({ username });",
            "rationale": "nosql sink",
        },
    ]

    doc = write_injection_report(
        tmp_path / "multi.html",
        findings,
        use_llm=False,
        target="http://app.local:4101",
    )

    assert "<h3>Code Injection</h3>" in doc
    assert "<h3>Server-side Template Injection</h3>" in doc
    assert "<h3>CRLF / Header Injection</h3>" in doc
    assert "<h3>NoSQL Injection</h3>" in doc
    assert "<h3>SQL Injection</h3>" not in doc
    assert "1 Code" in doc
    assert "1 SSTI" in doc
    assert "1 CRLF" in doc
    assert "1 NoSQL" in doc
    assert "CODE_EVAL_ARITHMETIC" in doc
    assert "SSTI_ARITHMETIC" in doc
    assert "137*73" in doc
    assert "XSS reflection" not in doc
    assert "(no payload summary)" not in doc
    assert "Deterministic" in doc


def test_write_injection_report_handles_empty_and_sparse_findings(tmp_path: Path) -> None:
    empty_doc = write_injection_report(
        tmp_path / "empty.html",
        [],
        target="https://app.example.com",
    )
    assert "0 of 0 endpoints" in empty_doc
    assert REPORT_CSP_META in empty_doc

    sparse_doc = write_injection_report(
        tmp_path / "sparse.html",
        [
            {
                "category": "SQL_INJECTION",
                "result": SimpleNamespace(outcome="CONFIRMED", proofs=[]),
                "handoff": {},
            }
        ],
        target="https://app.example.com",
    )
    assert '<div class="l">Confirmed vulnerable</div><div class="v">1</div>' in sparse_doc
    assert "1 of 1 endpoints" in sparse_doc


def test_write_injection_report_redacts_secrets_escapes_html_and_styles_error_verdict(
    tmp_path: Path,
) -> None:
    xss_proof = XSSProof(
        parameter_name="q",
        verification_method="dalfox_unencoded_reflection",
        evidence_refs=["art-1"],
        redacted_payload_summary='<script>alert(1)</script> api_key=leak42 " onmouseover="x',
        verified=False,
    )
    findings = [
        {
            "category": "XSS",
            "handoff": _sample_handoff(
                category="XSS",
                method="GET",
                url="https://admin:pw99@app.example.com/search?token=qtok77",
                param="q",
                location="QUERY",
                sink_ref="SNK-1",
                sink_kind="HTML_OUTPUT",
                sink_file="src/app.js",
                sink_line=10,
                rule_id="websec.js.xss",
            ),
            "result": _sample_result(
                outcome=ValidationOutcome.ERROR,
                proofs=[xss_proof],
                requests=103,
            ),
            "sink_code": '> 10 res.send("<script>alert(1)</script> Bearer secretTok99");',
            "rationale": '<script>alert(1)</script> Bearer secretTok99 " onmouseover="evil',
        }
    ]
    pending = [
        {
            "category": "SQL_INJECTION",
            "method": "GET",
            "path": "/admin?api_key=leak42",
            "parameter": "id",
            "rationale": "<script>alert(1)</script> Bearer secretTok99",
            "reason": "Blocked api_key=leak42",
            "status": "PLANNING_FAILED",
            "missing": ["<script>alert(1)</script>"],
        }
    ]

    doc = write_injection_report(
        tmp_path / "hardened.html",
        findings,
        pending=pending,
        target="https://admin:pw99@app.example.com/?token=qtok77",
        title='<script>alert(1)</script> Bearer secretTok99',
    )

    assert REPORT_CSP_META in doc
    assert "<script>alert(1)</script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert '" onmouseover="' not in doc
    for secret in ("secretTok99", "leak42", "pw99", "qtok77"):
        assert secret not in doc
    assert 'class="verdict error"' in doc
    assert 'class="tag error"' in doc


def test_write_injection_report_redacts_multiline_pem_in_code_snippet(
    tmp_path: Path,
) -> None:
    pem_snippet = (
        "10 const key = `-----BEGIN PRIVATE KEY-----\n"
        "> 11 MIIEvAIBADANBgkqhkiG9w0SECRETKEYBODY\n"
        "12 -----END PRIVATE KEY-----`;"
    )
    findings = [
        {
            "category": "CODE_INJECTION",
            "handoff": _sample_handoff(
                category="CODE_INJECTION",
                method="POST",
                url="http://app.local:4101/api/v1/calc",
                param="expr",
                location="JSON_BODY",
                sink_ref="SNK-PEM",
                sink_kind="CODE_EVAL",
                sink_file="src/keys.js",
                sink_line=11,
                rule_id="websec.js.code",
            ),
            "result": _sample_result(outcome=ValidationOutcome.CONFIRMED, requests=3),
            "sink_code": pem_snippet,
            "rationale": "Key snippet",
        }
    ]
    doc = write_injection_report(
        tmp_path / "pem.html",
        findings,
        target="http://app.local:4101",
    )
    assert "MIIEvAIBADANBgkqhkiG9w0SECRETKEYBODY" not in doc
    assert "[REDACTED_PEM]" in doc


def test_write_injection_report_aligns_cwe_and_aliases_with_taxonomy(
    tmp_path: Path,
) -> None:
    findings = [
        {
            "category": "KNOWN_CVE",
            "handoff": _sample_handoff(
                category="KNOWN_CVE",
                method="GET",
                url="http://app.local:4101/",
                param="v",
                location="QUERY",
                sink_ref="SNK-CVE",
                sink_kind="DEPENDENCY",
                sink_file="package.json",
                sink_line=1,
                rule_id="cve",
            ),
            "result": _sample_result(outcome=ValidationOutcome.CONFIRMED, requests=1),
            "rationale": "Known CVE",
        },
        {
            "category": "NOSQLI",
            "handoff": _sample_handoff(
                category="NOSQLI",
                method="POST",
                url="http://app.local:4101/users",
                param="u",
                location="JSON_BODY",
                sink_ref="SNK-NS",
                sink_kind="NOSQL_QUERY",
                sink_file="src/u.js",
                sink_line=5,
                rule_id="nosql",
            ),
            "result": _sample_result(outcome=ValidationOutcome.NOT_CONFIRMED, requests=2),
            "rationale": "NoSQL alias",
        },
        {
            "category": "COMMAND_INJECTION",
            "handoff": _sample_handoff(
                category="COMMAND_INJECTION",
                method="GET",
                url="http://app.local:4101/ping",
                param="h",
                location="QUERY",
                sink_ref="SNK-CMD",
                sink_kind="OS_COMMAND",
                sink_file="src/p.js",
                sink_line=8,
                rule_id="cmd",
            ),
            "result": _sample_result(outcome=ValidationOutcome.NOT_CONFIRMED, requests=2),
            "rationale": "Command alias",
        },
        {
            "category": "CUSTOM_NEW_CAT",
            "handoff": _sample_handoff(
                category="CUSTOM_NEW_CAT",
                method="GET",
                url="http://app.local:4101/custom",
                param="x",
                location="QUERY",
                sink_ref="SNK-X",
                sink_kind="OTHER",
                sink_file="src/x.js",
                sink_line=2,
                rule_id="custom",
            ),
            "result": _sample_result(outcome=ValidationOutcome.INCONCLUSIVE, requests=1),
            "rationale": "Custom cat",
        },
    ]
    doc = write_injection_report(
        tmp_path / "tax.html",
        findings,
        target="http://app.local:4101",
    )
    assert "CWE-1395" in doc
    assert "CWE-1035" not in doc
    assert 'class="finding nosql"' in doc
    assert "<h3>NoSQL Injection</h3>" in doc
    assert "CWE-943" in doc
    assert "<h3>OS Command Injection</h3>" in doc
    assert "CWE-78" in doc
    assert "CWE-74" in doc
    assert "CWE-20" not in doc


def test_write_injection_report_zero_confirmed_heading_stop_reason_other_sink_and_details(
    tmp_path: Path,
) -> None:
    res_err = _sample_result(outcome=ValidationOutcome.ERROR, requests=5)
    res_err.stop_reason = "TARGET_TIMEOUT https://u:p@host/?api_key=leak9"
    res_inc = _sample_result(outcome=ValidationOutcome.INCONCLUSIVE, requests=3)
    res_inc.stop_reason = "INSUFFICIENT_SIGNAL"

    findings = [
        {
            "category": "OS_COMMAND_INJECTION",
            "handoff": _sample_handoff(
                category="OS_COMMAND_INJECTION",
                method="GET",
                url="http://app.local:4101/api/ping",
                param="host",
                location="QUERY",
                sink_ref="SNK-1",
                sink_kind="OS_COMMAND",
                sink_file="src/ping.js",
                sink_line=9,
                rule_id="websec.js.cmd",
            ),
            "result": res_err,
            "rationale": "Command sink",
        },
        {
            "category": "SQL_INJECTION",
            "handoff": _sample_handoff(
                category="SQL_INJECTION",
                method="GET",
                url="http://app.local:4101/api/search",
                param="q",
                location="QUERY",
                sink_ref="SNK-2",
                sink_kind="SQL_QUERY",
                sink_file="src/search.js",
                sink_line=15,
                rule_id="websec.js.sqli",
            ),
            "result": res_inc,
            "rationale": "SQL sink",
        },
    ]

    doc = write_injection_report(
        tmp_path / "zero.html",
        findings,
        target="http://app.local:4101",
    )
    assert "0 of 2 endpoints<br>are" not in doc
    assert "confirmed" in doc.lower() and "0 of 2 endpoints" in doc
    assert "Stop reason" in doc
    assert "TARGET_TIMEOUT" in doc
    assert "INSUFFICIENT_SIGNAL" in doc
    assert "leak9" not in doc and "u:p@" not in doc
    assert ".finding.other .flow .node.sink" in doc
    assert "<details" in doc and "data-audit-details" in doc


def test_write_injection_report_interactive_toolbar_copy_buttons_and_csp_sha256(
    tmp_path: Path,
) -> None:
    import base64
    import hashlib
    import re

    proof = XSSProof(
        parameter_name="q",
        verification_method="dalfox_unencoded_reflection",
        evidence_refs=["art-1"],
        redacted_payload_summary="</script><script>alert(1)</script>",
        verified=True,
    )
    findings = [
        {
            "category": "XSS",
            "handoff": _sample_handoff(
                category="XSS",
                method="GET",
                url="http://app.local:4101/search",
                param="q",
                location="QUERY",
                sink_ref="SNK-1",
                sink_kind="HTML_OUTPUT",
                sink_file="src/app.js",
                sink_line=12,
                rule_id="websec.js.xss",
            ),
            "result": _sample_result(
                outcome=ValidationOutcome.CONFIRMED,
                proofs=[proof],
                requests=10,
            ),
            "rationale": "Reflected XSS",
        }
    ]

    doc = write_injection_report(
        tmp_path / "interactive.html",
        findings,
        target="http://app.local:4101",
    )
    assert "data-report-search" in doc
    assert 'data-filter-group="verdict"' in doc
    assert 'data-filter-select="category"' in doc
    assert 'data-view-mode="exec"' in doc
    assert 'data-view-mode="dev"' in doc
    assert 'data-view-mode="full"' in doc
    assert "data-theme-toggle" in doc
    assert "data-copy-for=" in doc

    scripts = re.findall(r"<script[^>]*>(.*?)</script>", doc, flags=re.S | re.I)
    assert len(scripts) == 1
    digest = base64.b64encode(hashlib.sha256(scripts[0].encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{digest}'" in doc
    script_src = re.search(r"script-src ([^;\"]+)", doc)
    assert script_src is not None and "unsafe-inline" not in script_src.group(1)
    assert "<script>alert(1)</script>" not in doc


def test_render_injection_pdf_refuses_symlink_destination(tmp_path: Path) -> None:
    import asyncio
    from unittest.mock import patch

    import pytest

    from websecuritycheck.results.render_injection_html import render_injection_pdf

    pdf_dest = tmp_path / "scan-report.pdf"
    orig_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == pdf_dest:
            return True
        return orig_is_symlink(self)

    with (
        patch.object(Path, "is_symlink", fake_is_symlink),
        pytest.raises(ValueError, match="symlink"),
    ):
        asyncio.run(render_injection_pdf("<html><body>ok</body></html>", pdf_dest))



