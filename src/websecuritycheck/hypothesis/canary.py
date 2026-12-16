"""Turn blackbox canary signals into hypotheses Module 3 can be asked to test.

A canary signal says "this input reacted to a harmless marker the way a
vulnerable one would". That is a reason to look, not a finding - the triage
layer already caps it at MEDIUM and marks it unconfirmed. This module keeps
both properties while giving the signal the same shape as a static
hypothesis, so the planning stages downstream need no second code path:

* every id is allocated here (`HYP-` / `VCR-`), never copied from a model;
* `endpoint_id` and `input_ref` are copied verbatim from the signal;
* there is no sink, so `sink_ref=None` and `sink_relationship=UNKNOWN`;
* confidence is capped at MEDIUM and never above the signal's own;
* `rationale` is tagged `[BLACKBOX_CANARY:<detector_id>]` and `provenance`
  maps the hypothesis to the signal it came from.

The canary's evidence refs (`CAN-EVD-007`) do not match the schema's
`^EVD-[0-9]{3,}$`. They are renumbered into a reserved range
(`EVD-900007`) far above anything Module 1 allocates, and the mapping is kept
in `GenerationResult.evidence_aliases`, so a renumbered ref can never be
mistaken for - or resolve to - an unrelated Module 1 evidence record.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TYPE_CHECKING

from ..domain.analysis_models import (
    ConfidenceLevel,
    Hypothesis,
    SinkRelationship,
    ValidationCapabilityRequirement,
    VulnerabilityCategory,
)
from .generate import (
    CAPABILITY_FOR,
    HEAVY_CATEGORIES,
    MAX_PRIORITY,
    MIN_PRIORITY,
    SIGNALS_FOR,
    GenerationResult,
    _Counter,
)

if TYPE_CHECKING:
    from ..triage.models import CanaryRunResult, CanarySignalRecord

#: Tag that opens the rationale of every canary-derived hypothesis.
CANARY_TAG = "BLACKBOX_CANARY"

#: Canary evidence is renumbered as `EVD-<offset + n>`. Module 1 numbers its
#: evidence from 1, so this range cannot collide with a real record.
CANARY_EVIDENCE_OFFSET = 900_000

_CANARY_EVIDENCE = re.compile(r"^CAN-EVD-([0-9]+)$")
_HYPOTHESIS_NUMBER = re.compile(r"^HYP-([0-9]+)$")
_PROPOSAL_NUMBER = re.compile(r"^VCR-([0-9]+)$")

_CONFIDENCE_ORDER = {ConfidenceLevel.LOW: 0, ConfidenceLevel.MEDIUM: 1, ConfidenceLevel.HIGH: 2}

_MISSING_FOR_CANARY = (
    "No source sink is tied to this input: the hypothesis rests on a single runtime "
    "canary response, which a benign reflection or a generic error page can also "
    "produce. A validation run, or a static trace, would settle it."
)

#: (category, endpoint_id, input_ref) - the identity two hypotheses share when
#: they make the same claim about the same parameter.
HypothesisKey = tuple[VulnerabilityCategory, str | None, str | None]


def canary_evidence_ref(raw: str) -> str | None:
    """`CAN-EVD-007` -> `EVD-900007`; anything else is not a canary ref -> None."""
    match = _CANARY_EVIDENCE.match(raw)
    if match is None:
        return None
    return f"EVD-{CANARY_EVIDENCE_OFFSET + int(match.group(1))}"


def generate_hypotheses_from_canary(
    canary_result: CanaryRunResult,
    *,
    start_index: int = 1,
    proposal_start_index: int | None = None,
) -> GenerationResult:
    """One hypothesis per usable canary signal, numbered from `start_index`.

    A signal that cannot be grounded (no evidence ref in the expected shape)
    or that repeats a claim already made becomes a line in `limitations`, the
    same rule `generate_hypotheses` follows: "nothing here" must stay
    distinguishable from "we did not look".
    """
    counter = _Counter(
        start=start_index,
        proposal_start=proposal_start_index if proposal_start_index is not None else start_index,
    )
    return _from_signals(canary_result.signals, counter=counter, already_claimed={})


def merge_canary_hypotheses(
    static: GenerationResult,
    canary_result: CanaryRunResult,
) -> GenerationResult:
    """Static hypotheses plus the canary ones that add something new.

    Numbering continues after the highest static id. A canary signal making
    the same claim as a static hypothesis (same category, endpoint and input)
    adds no hypothesis; it is recorded in `corroborated_by_canary` instead,
    because a second, independent kind of evidence pointing at the same
    parameter is worth knowing - it just must not be planned twice.
    """
    counter = _Counter(
        start=_next_number(
            (hypothesis.hypothesis_id for hypothesis in static.hypotheses), _HYPOTHESIS_NUMBER
        ),
        proposal_start=_next_number(
            (
                proposal.proposal_id
                for hypothesis in static.hypotheses
                for proposal in hypothesis.validation_proposals
            ),
            _PROPOSAL_NUMBER,
        ),
    )
    claimed = {_key(h): h.hypothesis_id for h in static.hypotheses}
    added = _from_signals(canary_result.signals, counter=counter, already_claimed=claimed)

    merged = GenerationResult(
        hypotheses=[*static.hypotheses, *added.hypotheses],
        limitations=[*static.limitations, *added.limitations],
        provenance={**static.provenance, **added.provenance},
        evidence_aliases={**static.evidence_aliases, **added.evidence_aliases},
        corroborated_by_canary={
            key: list(value) for key, value in static.corroborated_by_canary.items()
        },
    )
    for hypothesis_id, signal_ids in added.corroborated_by_canary.items():
        merged.corroborated_by_canary.setdefault(hypothesis_id, []).extend(signal_ids)
    return merged


def _from_signals(
    signals: Iterable[CanarySignalRecord],
    *,
    counter: _Counter,
    already_claimed: dict[HypothesisKey, str],
) -> GenerationResult:
    out = GenerationResult()
    claimed = dict(already_claimed)
    static_ids = set(already_claimed.values())

    for signal in signals:
        category = signal.vulnerability_category
        if category == VulnerabilityCategory.KNOWN_CVE:
            out.limitations.append(
                f"{signal.signal_id}: a canary signal cannot carry a KNOWN_CVE claim, "
                "so no hypothesis was generated"
            )
            continue

        key: HypothesisKey = (category, signal.endpoint_id, signal.input_ref)
        holder = claimed.get(key)
        if holder is not None:
            if holder in static_ids:
                out.corroborated_by_canary.setdefault(holder, []).append(signal.signal_id)
                out.limitations.append(
                    f"{signal.signal_id}: same {category.value} claim on input "
                    f"{signal.input_ref} as {holder} from static analysis; kept as "
                    "corroboration, not as a second hypothesis"
                )
            else:
                out.limitations.append(
                    f"{signal.signal_id}: repeats the {category.value} claim on input "
                    f"{signal.input_ref} already made by {holder}; not duplicated"
                )
            continue

        evidence_refs, aliases = _evidence_of(signal)
        if not evidence_refs:
            out.limitations.append(
                f"{signal.signal_id}: canary signal carries no CAN-EVD- evidence "
                "reference, so no hypothesis could be grounded"
            )
            continue

        hypothesis = _hypothesis(signal, evidence_refs, counter)
        out.hypotheses.append(hypothesis)
        out.provenance[hypothesis.hypothesis_id] = signal.signal_id
        out.evidence_aliases.update(aliases)
        claimed[key] = hypothesis.hypothesis_id

    return out


def _hypothesis(
    signal: CanarySignalRecord,
    evidence_refs: list[str],
    counter: _Counter,
) -> Hypothesis:
    category = signal.vulnerability_category
    hypothesis_id = counter.hypothesis_id()
    confidence = _capped(signal.confidence)
    proposal = ValidationCapabilityRequirement(
        proposal_id=counter.proposal_id(),
        hypothesis_ref=hypothesis_id,
        vulnerability_category=category,
        suggested_capability=CAPABILITY_FOR[category],
        target_endpoint_id=signal.endpoint_id,
        target_input_ref=signal.input_ref,
        evidence_refs=evidence_refs,
        priority=_priority(category, confidence),
        expected_signals=list(SIGNALS_FOR[category]),
    )
    return Hypothesis(
        hypothesis_id=hypothesis_id,
        vulnerability_category=category,
        target_endpoint_id=signal.endpoint_id,
        input_ref=signal.input_ref,
        sink_ref=None,
        sink_relationship=SinkRelationship.UNKNOWN,
        confidence=confidence,
        rationale=f"[{CANARY_TAG}:{signal.detector_id}] {signal.rationale}",
        missing_evidence=[_MISSING_FOR_CANARY],
        supporting_evidence_refs=evidence_refs,
        validation_proposals=[proposal],
    )


def _evidence_of(signal: CanarySignalRecord) -> tuple[list[str], dict[str, str]]:
    """Normalized, deduplicated evidence refs plus the alias map back to them."""
    raw_refs = [*signal.evidence_refs, *(item.evidence_ref for item in signal.evidence)]
    aliases: dict[str, str] = {}
    for raw in raw_refs:
        normalized = canary_evidence_ref(raw)
        if normalized is not None:
            aliases[normalized] = raw
    return sorted(aliases), aliases


def _capped(level: ConfidenceLevel) -> ConfidenceLevel:
    """Never above MEDIUM, never above what the signal itself claimed."""
    return min(level, ConfidenceLevel.MEDIUM, key=lambda item: _CONFIDENCE_ORDER[item])


def _priority(category: VulnerabilityCategory, confidence: ConfidenceLevel) -> int:
    """Same scale as static hypotheses, minus the traced-flow bonus a canary lacks."""
    base = {ConfidenceLevel.HIGH: 8, ConfidenceLevel.MEDIUM: 5, ConfidenceLevel.LOW: 3}[
        confidence
    ]
    if category in HEAVY_CATEGORIES:
        base += 1
    return max(MIN_PRIORITY, min(MAX_PRIORITY, base))


def _key(hypothesis: Hypothesis) -> HypothesisKey:
    return (hypothesis.vulnerability_category, hypothesis.target_endpoint_id, hypothesis.input_ref)


def _next_number(ids: Iterable[str], pattern: re.Pattern[str]) -> int:
    highest = 0
    for item in ids:
        match = pattern.match(item)
        if match is not None:
            highest = max(highest, int(match.group(1)))
    return highest + 1
