"""Tests for canary-derived hypotheses and the guard's canary branch.

A canary signal is a reason to look, never a finding. These tests pin the
three properties that must survive the conversion: identifiers are allocated
by code and copied from the signal, confidence never rises above the signal
or MEDIUM, and a hypothesis that goes beyond its signal is refused.
"""

from __future__ import annotations

import pytest

from websecuritycheck.analysis.correlation import (
    CorrelationKind,
    CorrelationRecord,
    CorrelationStatus,
    IndependenceAssessment,
    IndependenceStatus,
)
from websecuritycheck.analysis.cve import InjectionSubtype
from websecuritycheck.domain.analysis_models import (
    ConfidenceLevel,
    Module2Output,
    SinkRelationship,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.hypothesis import (
    CANARY_EVIDENCE_OFFSET,
    CANARY_TAG,
    CAPABILITY_FOR,
    SIGNALS_FOR,
    canary_evidence_ref,
    check_hypotheses,
    generate_hypotheses,
    generate_hypotheses_from_canary,
    merge_canary_hypotheses,
)
from websecuritycheck.triage.models import (
    CanaryRunResult,
    CanarySignalRecord,
    CanaryStopReason,
)

ENDPOINT = "a" * 12
INJECTION_CATEGORIES = [
    c for c in VulnerabilityCategory if c is not VulnerabilityCategory.KNOWN_CVE
]


def _signal(**overrides) -> CanarySignalRecord:
    base = {
        "signal_id": "CAN-0123456789ab",
        "detector_id": "xss_unencoded_marker",
        "vulnerability_category": VulnerabilityCategory.XSS,
        "endpoint_id": ENDPOINT,
        "input_ref": "INP-002",
        "parameter_name": "q",
        "location": InputLocation.QUERY,
        "confidence": ConfidenceLevel.MEDIUM,
        "rationale": "Unencoded XSS canary marker reflected in HTML response.",
        "evidence_refs": ("CAN-EVD-007",),
    }
    base.update(overrides)
    return CanarySignalRecord(**base)


def _run(*signals: CanarySignalRecord) -> CanaryRunResult:
    return CanaryRunResult(signals=signals, stop_reason=CanaryStopReason.COMPLETED)


def _output() -> Module2Output:
    """One endpoint, two inputs: INP-001 (`id`, has a SQL sink) and INP-002 (`q`)."""
    inputs = [
        {
            "input_id": input_id,
            "endpoint_id": ENDPOINT,
            "location": "QUERY",
            "parameter_name": name,
            "evidence_refs": ["EVD-001"],
            "observation_refs": [],
        }
        for input_id, name in (("INP-001", "id"), ("INP-002", "q"))
    ]
    return Module2Output.model_validate(
        {
            "assessment_id": "ASM-001",
            "target_id": "TGT-001",
            "generated_at": "2026-12-16T00:00:00Z",
            "analysis_evidence_records": [],
            "inputs": inputs,
            "sink_candidates": [
                {
                    "sink_id": "SNK-001",
                    "sink_kind": "SQL_QUERY",
                    "file_path": "src/index.js",
                    "start_line": 42,
                    "rule_id": "rule.sqli",
                    "has_static_taint_flow": True,
                    "dataflow_steps": ["src/index.js:12 request.query.id"],
                    "confidence": "HIGH",
                    "evidence_refs": ["EVD-004"],
                    "observation_refs": [],
                }
            ],
            "cve_candidates": [],
            "hypotheses": [],
            "limitations": [],
        }
    )


def _static_record() -> CorrelationRecord:
    return CorrelationRecord(
        correlation_id="COR-" + "a" * 16,
        kind=CorrelationKind.INPUT_SINK,
        status=CorrelationStatus.VERIFIED,
        confidence=ConfidenceLevel.HIGH,
        injection_subtype=InjectionSubtype.SQL_INJECTION,
        vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
        endpoint_id=ENDPOINT,
        input_ref="INP-001",
        sink_ref="SNK-001",
        sink_relationship=SinkRelationship.STATIC_TAINT_FLOW_FOUND,
        relation_evidence_refs=["EVD-004"],
        independent_relation_source_count=2,
        independence=IndependenceAssessment(
            status=IndependenceStatus.INDEPENDENT, distinct_execution_count=2
        ),
        rationale="Parameter flows into a raw SQL string.",
    )


# --------------------------------------------------------------------------- #
# Conversion
# --------------------------------------------------------------------------- #


def test_canary_evidence_ref_renumbers_into_reserved_range():
    assert canary_evidence_ref("CAN-EVD-007") == f"EVD-{CANARY_EVIDENCE_OFFSET + 7}"
    assert canary_evidence_ref("EVD-007") is None
    assert canary_evidence_ref("CAN-EVD-") is None


def test_signal_becomes_a_grounded_unconfirmed_hypothesis():
    signal = _signal()
    result = generate_hypotheses_from_canary(_run(signal))

    assert len(result.hypotheses) == 1
    hypothesis = result.hypotheses[0]
    assert hypothesis.hypothesis_id == "HYP-001"
    # Targeting is copied from the signal, never chosen.
    assert hypothesis.target_endpoint_id == signal.endpoint_id
    assert hypothesis.input_ref == signal.input_ref
    # No sink was observed.
    assert hypothesis.sink_ref is None
    assert hypothesis.sink_relationship == SinkRelationship.UNKNOWN
    assert hypothesis.confidence == ConfidenceLevel.MEDIUM
    assert hypothesis.rationale.startswith(f"[{CANARY_TAG}:xss_unencoded_marker]")
    assert hypothesis.missing_evidence, "the gap a canary leaves must be stated"
    # Evidence is renumbered and traceable back to the canary exchange.
    assert hypothesis.supporting_evidence_refs == ["EVD-900007"]
    assert result.evidence_aliases == {"EVD-900007": "CAN-EVD-007"}
    assert result.provenance == {"HYP-001": signal.signal_id}

    [proposal] = hypothesis.validation_proposals
    assert proposal.proposal_id == "VCR-001"
    assert proposal.suggested_capability == CAPABILITY_FOR[VulnerabilityCategory.XSS]
    assert proposal.expected_signals == list(SIGNALS_FOR[VulnerabilityCategory.XSS])
    assert proposal.target_input_ref == signal.input_ref


@pytest.mark.parametrize("category", INJECTION_CATEGORIES)
def test_every_injection_category_yields_a_schema_valid_hypothesis(category):
    result = generate_hypotheses_from_canary(_run(_signal(vulnerability_category=category)))

    [hypothesis] = result.hypotheses
    assert hypothesis.vulnerability_category == category
    assert hypothesis.validation_proposals[0].suggested_capability == CAPABILITY_FOR[category]


def test_low_signal_is_not_promoted():
    result = generate_hypotheses_from_canary(_run(_signal(confidence=ConfidenceLevel.LOW)))
    assert result.hypotheses[0].confidence == ConfidenceLevel.LOW


def test_numbering_continues_from_start_index():
    result = generate_hypotheses_from_canary(_run(_signal()), start_index=11)
    hypothesis = result.hypotheses[0]
    assert hypothesis.hypothesis_id == "HYP-011"
    assert hypothesis.validation_proposals[0].proposal_id == "VCR-011"


def test_signal_without_canary_evidence_is_a_limitation_not_a_hypothesis():
    result = generate_hypotheses_from_canary(
        _run(_signal(evidence_refs=("EVD-001", "something-else")))
    )
    assert result.hypotheses == []
    assert any("no CAN-EVD- evidence" in line for line in result.limitations)


def test_repeated_claim_from_two_signals_is_planned_once():
    first = _signal(signal_id="CAN-000000000001")
    second = _signal(signal_id="CAN-000000000002", evidence_refs=("CAN-EVD-008",))
    result = generate_hypotheses_from_canary(_run(first, second))

    assert len(result.hypotheses) == 1
    assert any("not duplicated" in line for line in result.limitations)


# --------------------------------------------------------------------------- #
# Merging with static hypotheses
# --------------------------------------------------------------------------- #


def test_merge_keeps_static_adds_new_and_records_corroboration():
    static = generate_hypotheses(_output(), [_static_record()])
    assert [h.hypothesis_id for h in static.hypotheses] == ["HYP-001"]

    corroborating = _signal(
        signal_id="CAN-00000000000a",
        detector_id="sqli_error_signature",
        vulnerability_category=VulnerabilityCategory.SQL_INJECTION,
        input_ref="INP-001",
        parameter_name="id",
    )
    new = _signal(signal_id="CAN-00000000000b")
    merged = merge_canary_hypotheses(static, _run(corroborating, new))

    ids = [h.hypothesis_id for h in merged.hypotheses]
    assert ids == ["HYP-001", "HYP-002"], "numbering continues, nothing duplicated"
    assert merged.corroborated_by_canary == {"HYP-001": ["CAN-00000000000a"]}
    assert merged.provenance["HYP-001"] == static.provenance["HYP-001"]
    assert merged.provenance["HYP-002"] == "CAN-00000000000b"
    proposal_ids = [p.proposal_id for h in merged.hypotheses for p in h.validation_proposals]
    assert len(proposal_ids) == len(set(proposal_ids))
    # Corroboration never promotes the static hypothesis.
    assert merged.hypotheses[0] == static.hypotheses[0]


# --------------------------------------------------------------------------- #
# Guard
# --------------------------------------------------------------------------- #


def _merged_and_signals():
    output = _output()
    record = _static_record()
    static = generate_hypotheses(output, [record])
    signal = _signal(signal_id="CAN-00000000000b")
    merged = merge_canary_hypotheses(static, _run(signal))
    return output, record, merged, {signal.signal_id: signal}


def test_guard_accepts_merged_result_when_given_the_signals():
    output, record, merged, signals = _merged_and_signals()
    assert (
        check_hypotheses(
            merged.hypotheses, output, [record], merged.provenance, canary_signals=signals
        )
        == []
    )


def test_guard_without_signals_refuses_canary_hypothesis_as_untraceable():
    output, record, merged, _signals = _merged_and_signals()
    violations = check_hypotheses(merged.hypotheses, output, [record], merged.provenance)
    assert any("HYP-002" in v and "not traceable" in v for v in violations)


@pytest.mark.parametrize(
    ("update", "expected"),
    [
        ({"confidence": ConfidenceLevel.HIGH}, "cannot exceed MEDIUM"),
        ({"input_ref": "INP-001"}, "is not the input"),
        (
            {"sink_ref": "SNK-001", "sink_relationship": SinkRelationship.UNVERIFIED_STATIC_SINK},
            "observes no sink",
        ),
        ({"supporting_evidence_refs": ["EVD-004"]}, "not referenced by canary signal"),
        ({"vulnerability_category": VulnerabilityCategory.SSTI}, "differs from canary signal"),
    ],
)
def test_guard_refuses_a_canary_hypothesis_that_goes_beyond_its_signal(update, expected):
    output, record, merged, signals = _merged_and_signals()
    tampered = merged.hypotheses[1].model_copy(update=update)
    violations = check_hypotheses(
        [merged.hypotheses[0], tampered],
        output,
        [record],
        merged.provenance,
        canary_signals=signals,
    )
    assert any(expected in v for v in violations), violations
