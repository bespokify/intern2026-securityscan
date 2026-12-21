"""Curated offline OWASP A05 Opengrep ruleset registry and trust policy builder."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from websecuritycheck.domain.analysis_models import CweId, SinkKind

from ..ast_taint.models import REVIEWED_AST_TAINT_PRODUCER
from ..cve import InjectionSubtype
from ..route_binding.models import REVIEWED_STATIC_ROUTE_PRODUCER
from .policy import (
    REVIEWED_CLOUDFLARE_RULESET_ENTRY,
    ApprovedRulesetEntry,
    ApprovedRuleSpec,
    ApprovedVulnerableApiEntry,
    CorrelationTrustPolicy,
    RuleMode,
)

DEFAULT_A05_RULESETS_DIR = Path(__file__).resolve().parents[4] / "config" / "opengrep_rules"

PINNED_JS_TS_A05_RULESET_SHA256 = (
    "a2f17d7dc6ed6143cf930534722816c4b25a2d717f3dba72c8e2ba493d42f87f"
)
PINNED_PYTHON_A05_RULESET_SHA256 = (
    "203f1f795a1395e93dea04091daeee6bcd17e46d3ee6249ef2fbbf5d6fbfd795"
)
PINNED_COMBINED_A05_RULESET_SHA256 = (
    "5bbebcd0308294ec624bc00a88d35e6db0bcbcdb55b86a708156e15938144c22"
)

_JS_TS_A05_RULES: tuple[ApprovedRuleSpec, ...] = (
    ApprovedRuleSpec(
        rule_id="websec.js.a05.sql-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.SQL_QUERY,
        subtype=InjectionSubtype.SQL_INJECTION,
        cwe_ids=frozenset({CweId("CWE-89")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.nosql-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.NOSQL_QUERY,
        subtype=InjectionSubtype.NOSQL_INJECTION,
        cwe_ids=frozenset({CweId("CWE-943")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.command-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.OS_COMMAND,
        subtype=InjectionSubtype.OS_COMMAND_INJECTION,
        cwe_ids=frozenset({CweId("CWE-78")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.ssti-template-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.TEMPLATE_RENDER,
        subtype=InjectionSubtype.SSTI,
        cwe_ids=frozenset({CweId("CWE-1336")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.code-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.CODE_EVAL,
        subtype=InjectionSubtype.CODE_INJECTION,
        cwe_ids=frozenset({CweId("CWE-94"), CweId("CWE-95")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.xss-html-output",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.HTML_OUTPUT,
        subtype=InjectionSubtype.XSS,
        cwe_ids=frozenset({CweId("CWE-79")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.crlf-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.HEADER_OUTPUT,
        subtype=InjectionSubtype.CRLF_INJECTION,
        cwe_ids=frozenset({CweId("CWE-93"), CweId("CWE-113")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.dom-xss",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.HTML_OUTPUT,
        subtype=InjectionSubtype.XSS,
        cwe_ids=frozenset({CweId("CWE-79")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.xpath-xml-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.LDAP_OR_XPATH,
        subtype=InjectionSubtype.XPATH_INJECTION,
        cwe_ids=frozenset({CweId("CWE-91"), CweId("CWE-643")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.ldap-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.LDAP_OR_XPATH,
        subtype=InjectionSubtype.LDAP_INJECTION,
        cwe_ids=frozenset({CweId("CWE-90")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.js.a05.argument-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.OS_COMMAND,
        subtype=InjectionSubtype.OS_COMMAND_INJECTION,
        cwe_ids=frozenset({CweId("CWE-88")}),
    ),
)

_PYTHON_A05_RULES: tuple[ApprovedRuleSpec, ...] = (
    ApprovedRuleSpec(
        rule_id="websec.py.a05.sql-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.SQL_QUERY,
        subtype=InjectionSubtype.SQL_INJECTION,
        cwe_ids=frozenset({CweId("CWE-89")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.orm-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.ORM_QUERY,
        subtype=InjectionSubtype.ORM_QUERY_INJECTION,
        cwe_ids=frozenset({CweId("CWE-564"), CweId("CWE-89")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.nosql-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.NOSQL_QUERY,
        subtype=InjectionSubtype.NOSQL_INJECTION,
        cwe_ids=frozenset({CweId("CWE-943")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.command-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.OS_COMMAND,
        subtype=InjectionSubtype.OS_COMMAND_INJECTION,
        cwe_ids=frozenset({CweId("CWE-78")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.ssti-template-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.TEMPLATE_RENDER,
        subtype=InjectionSubtype.SSTI,
        cwe_ids=frozenset({CweId("CWE-1336")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.ldap-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.LDAP_OR_XPATH,
        subtype=InjectionSubtype.LDAP_INJECTION,
        cwe_ids=frozenset({CweId("CWE-90")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.xpath-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.LDAP_OR_XPATH,
        subtype=InjectionSubtype.XPATH_INJECTION,
        cwe_ids=frozenset({CweId("CWE-91"), CweId("CWE-643")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.code-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.CODE_EVAL,
        subtype=InjectionSubtype.CODE_INJECTION,
        cwe_ids=frozenset({CweId("CWE-94"), CweId("CWE-95")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.xss-html-output",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.HTML_OUTPUT,
        subtype=InjectionSubtype.XSS,
        cwe_ids=frozenset({CweId("CWE-79")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.crlf-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.HEADER_OUTPUT,
        subtype=InjectionSubtype.CRLF_INJECTION,
        cwe_ids=frozenset({CweId("CWE-93"), CweId("CWE-113")}),
    ),
    ApprovedRuleSpec(
        rule_id="websec.py.a05.argument-injection",
        mode=RuleMode.TAINT,
        sink_kind=SinkKind.OS_COMMAND,
        subtype=InjectionSubtype.OS_COMMAND_INJECTION,
        cwe_ids=frozenset({CweId("CWE-88")}),
    ),
)

REVIEWED_JS_TS_A05_RULESET_ENTRY = ApprovedRulesetEntry(
    ruleset_id="rules/a05-js-ts",
    sha256=PINNED_JS_TS_A05_RULESET_SHA256,
    review_ref="SECURITY-REVIEW-2026-A05-JS-TS",
    rules=_JS_TS_A05_RULES,
)

REVIEWED_PYTHON_A05_RULESET_ENTRY = ApprovedRulesetEntry(
    ruleset_id="rules/a05-python",
    sha256=PINNED_PYTHON_A05_RULESET_SHA256,
    review_ref="SECURITY-REVIEW-2026-A05-PYTHON",
    rules=_PYTHON_A05_RULES,
)

REVIEWED_COMBINED_A05_RULESET_ENTRY = ApprovedRulesetEntry(
    ruleset_id="rules/a05-combined",
    sha256=PINNED_COMBINED_A05_RULESET_SHA256,
    review_ref="SECURITY-REVIEW-2026-A05-COMBINED",
    rules=(*_JS_TS_A05_RULES, *_PYTHON_A05_RULES),
)


def build_reviewed_a05_trust_policy(
    *,
    include_cloudflare: bool = True,
    include_js_ts: bool = True,
    include_python: bool = True,
    include_combined_dir: bool = True,
    extra_rulesets: Sequence[ApprovedRulesetEntry] = (),
    extra_vulnerable_apis: Sequence[ApprovedVulnerableApiEntry] = (),
) -> CorrelationTrustPolicy:
    """Build an opt-in CorrelationTrustPolicy with curated A05 rulesets and AST producers.

    `DEFAULT_CORRELATION_TRUST_POLICY` remains strictly empty (fail-closed);
    callers explicitly opt into curated offline A05 rulesets via this builder.
    """
    rulesets: list[ApprovedRulesetEntry] = []
    if include_cloudflare:
        rulesets.append(REVIEWED_CLOUDFLARE_RULESET_ENTRY)
    if include_js_ts:
        rulesets.append(REVIEWED_JS_TS_A05_RULESET_ENTRY)
    if include_python:
        rulesets.append(REVIEWED_PYTHON_A05_RULESET_ENTRY)
    if include_combined_dir:
        rulesets.append(REVIEWED_COMBINED_A05_RULESET_ENTRY)
    rulesets.extend(extra_rulesets)

    return CorrelationTrustPolicy(
        approved_rulesets=tuple(rulesets),
        trusted_route_producers=(REVIEWED_STATIC_ROUTE_PRODUCER,),
        trusted_taint_producers=(REVIEWED_AST_TAINT_PRODUCER,),
        approved_vulnerable_apis=tuple(extra_vulnerable_apis),
    )


__all__ = [
    "DEFAULT_A05_RULESETS_DIR",
    "PINNED_COMBINED_A05_RULESET_SHA256",
    "PINNED_JS_TS_A05_RULESET_SHA256",
    "PINNED_PYTHON_A05_RULESET_SHA256",
    "REVIEWED_COMBINED_A05_RULESET_ENTRY",
    "REVIEWED_JS_TS_A05_RULESET_ENTRY",
    "REVIEWED_PYTHON_A05_RULESET_ENTRY",
    "build_reviewed_a05_trust_policy",
]
