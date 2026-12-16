"""Lightweight, FP-resistant OWASP A05:2025 blackbox canary detectors (Stage 8)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import quote

from websecuritycheck.domain.analysis_models import (
    ConfidenceLevel,
    InputCandidate,
    VulnerabilityCategory,
)
from websecuritycheck.domain.enums import InputLocation
from websecuritycheck.domain.models import EndpointDefinition

from .models import (
    CanaryBaseline,
    CanaryDetector,
    CanaryEvidence,
    CanarySignalRecord,
)
from .runner import CanaryBudgetExhaustedError, CanaryHttpResponse, CanaryProbeClient

DBMS_ERROR_SIGNATURES: tuple[str, ...] = (
    "SQLITE_ERROR",
    "PG::SyntaxError",
    "You have an error in your SQL syntax",
    "ORA-00",
    "ODBC",
    "SequelizeDatabaseError",
    "OperationalError",
    "syntax error at or near",
    "unclosed quotation mark",
    "MySQLSyntaxErrorException",
    "SQLSTATE",
)

_SQLI_UNAMBIGUOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SQLITE_ERROR", re.compile(r"SQLITE_ERROR", re.IGNORECASE)),
    ("PG::SyntaxError", re.compile(r"PG::SyntaxError", re.IGNORECASE)),
    (
        "You have an error in your SQL syntax",
        re.compile(r"You have an error in your SQL syntax", re.IGNORECASE),
    ),
    ("ORA-", re.compile(r"\bORA-\d{4,5}\b", re.IGNORECASE)),
    ("SequelizeDatabaseError", re.compile(r"SequelizeDatabaseError", re.IGNORECASE)),
    ("SequelizeBaseError", re.compile(r"SequelizeBaseError", re.IGNORECASE)),
    ("ER_PARSE_ERROR", re.compile(r"\bER_PARSE_ERROR\b", re.IGNORECASE)),
    (
        "SQL syntax; check the manual",
        re.compile(r"SQL syntax;\s*check the manual", re.IGNORECASE),
    ),
    ("syntax error at or near", re.compile(r"syntax error at or near", re.IGNORECASE)),
    ("unclosed quotation mark", re.compile(r"unclosed quotation mark", re.IGNORECASE)),
    ("MySQLSyntaxErrorException", re.compile(r"MySQLSyntaxErrorException", re.IGNORECASE)),
)
_SQLI_ERROR_STATUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ODBC", re.compile(r"\bODBC\b", re.IGNORECASE)),
    ("OperationalError", re.compile(r"\bOperationalError\b", re.IGNORECASE)),
    ("SQLSTATE", re.compile(r"\bSQLSTATE\b", re.IGNORECASE)),
)

XSS_CANARY_PAYLOAD = "wsc9x4k<'\">"
_XSS_UNENCODED_MARKERS: tuple[str, ...] = (
    "wsc9x4k<'\">",
    "wsc9x4k<'",
    'wsc9x4k<"',
    "wsc9x4k<>",
)
_HTML_CONTENT_TYPES: frozenset[str] = frozenset({"text/html", "application/xhtml+xml"})
_SENSITIVE_OR_TRANSPORT_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
    }
)

_SUPPORTED_LOCATIONS: frozenset[InputLocation] = frozenset(
    {
        InputLocation.QUERY,
        InputLocation.FORM,
        InputLocation.JSON_BODY,
        InputLocation.PATH,
        InputLocation.HEADER,
    }
)


def _is_html_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    media_type = content_type.split(";", 1)[0].strip().casefold()
    return media_type in _HTML_CONTENT_TYPES


def _make_signal_record(
    *,
    detector_id: str,
    category: VulnerabilityCategory,
    endpoint: EndpointDefinition,
    candidate: InputCandidate,
    confidence: ConfidenceLevel,
    rationale: str,
    evidences: Sequence[CanaryEvidence],
) -> CanarySignalRecord:
    digest = hashlib.sha256(
        (
            f"{detector_id}|{category.value}|{endpoint.endpoint_id}|"
            f"{candidate.input_id}|{candidate.location.value}|{candidate.parameter_name}"
        ).encode()
    ).hexdigest()[:12]
    evd_tuple = tuple(evidences)
    return CanarySignalRecord(
        signal_id=f"CAN-{digest}",
        detector_id=detector_id,
        vulnerability_category=category,
        endpoint_id=endpoint.endpoint_id,
        input_ref=candidate.input_id,
        parameter_name=candidate.parameter_name,
        location=candidate.location,
        confidence=confidence,
        rationale=rationale,
        evidence=evd_tuple,
        evidence_refs=tuple(e.evidence_ref for e in evd_tuple),
    )


async def _send_input_probe(
    endpoint: EndpointDefinition,
    candidate: InputCandidate,
    client: CanaryProbeClient,
    *,
    value: Any,
    payload_summary: str,
    raw_query_override: str | None = None,
    extra_params: Mapping[str, str] | None = None,
    json_override: Any = None,
) -> CanaryHttpResponse | None:
    """Send a single location-aware probe via `CanaryProbeClient`; return None if budget spent."""
    if candidate.location not in _SUPPORTED_LOCATIONS:
        return None
    if (
        candidate.location == InputLocation.HEADER
        and candidate.parameter_name.casefold().strip() in _SENSITIVE_OR_TRANSPORT_HEADERS
    ):
        return None
    if client.remaining_input_budget <= 0:
        return None

    base_url = f"{endpoint.origin.rstrip('/')}/{endpoint.path.lstrip('/')}"
    method = endpoint.method.upper().strip()
    params: Mapping[str, str] | None = None
    data: Mapping[str, str] | None = None
    json_body: Any = None
    headers: Mapping[str, str] | None = None

    if candidate.location == InputLocation.QUERY:
        if raw_query_override is not None:
            sep = "&" if "?" in base_url else "?"
            base_url = f"{base_url}{sep}{raw_query_override}"
        elif extra_params is not None:
            params = dict(extra_params)
        else:
            params = {candidate.parameter_name: str(value)}
    elif candidate.location == InputLocation.FORM:
        data = {candidate.parameter_name: str(value)}
    elif candidate.location == InputLocation.JSON_BODY:
        json_body = (
            json_override if json_override is not None else {candidate.parameter_name: value}
        )
    elif candidate.location == InputLocation.PATH:
        placeholder = f"{{{candidate.parameter_name}}}"
        encoded = quote(str(value), safe="")
        if placeholder in base_url:
            base_url = base_url.replace(placeholder, encoded)
        else:
            base_url = f"{base_url.rstrip('/')}/{encoded}"
    elif candidate.location == InputLocation.HEADER:
        headers = {candidate.parameter_name: str(value)}

    try:
        return await client.send_probe(
            method=method,
            url=base_url,
            params=params,
            data=data,
            json_body=json_body,
            headers=headers,
            payload_summary=payload_summary,
        )
    except CanaryBudgetExhaustedError:
        if client.remaining_total_budget <= 0:
            raise
        return None


class SQLiCanaryDetector:
    """Lightweight SQL injection canary using DBMS error signatures and quote differential."""

    detector_id: str = "sqli_canary"

    async def probe(
        self,
        *,
        endpoint: EndpointDefinition,
        candidate: InputCandidate,
        baseline: CanaryBaseline,
        client: CanaryProbeClient,
    ) -> Sequence[CanarySignalRecord]:
        for payload, summary, label_desc in (
            ("'", "sqli_single_quote", "single quote"),
            ("'))", "sqli_parenthesized_quote", "parenthesized closing quote ('))"),
        ):
            resp = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value=payload,
                payload_summary=summary,
            )
            if resp is None:
                return ()

            if (
                resp.status_code == baseline.status_code
                and resp.body_sha256 == baseline.body_sha256
            ):
                continue

            patterns = list(_SQLI_UNAMBIGUOUS_PATTERNS)
            if resp.status_code >= 400:
                patterns.extend(_SQLI_ERROR_STATUS_PATTERNS)

            matched_sig = next(
                (
                    label
                    for label, pattern in patterns
                    if pattern.search(resp.body_text)
                    and not pattern.search(baseline.body_excerpt)
                ),
                None,
            )
            if matched_sig is not None:
                return (
                    _make_signal_record(
                        detector_id=self.detector_id,
                        category=VulnerabilityCategory.SQL_INJECTION,
                        endpoint=endpoint,
                        candidate=candidate,
                        confidence=ConfidenceLevel.MEDIUM,
                        rationale=(
                            f"New DBMS error signature ({matched_sig}) triggered by {label_desc}"
                        ),
                        evidences=(resp.evidence,),
                    ),
                )

            if baseline.status_code == 200 and resp.status_code == 500:
                ctrl = await _send_input_probe(
                    endpoint,
                    candidate,
                    client,
                    value="''",
                    payload_summary="sqli_escaped_quote_control",
                )
                if ctrl is not None and ctrl.status_code == 200:
                    return (
                        _make_signal_record(
                            detector_id=self.detector_id,
                            category=VulnerabilityCategory.SQL_INJECTION,
                            endpoint=endpoint,
                            candidate=candidate,
                            confidence=ConfidenceLevel.LOW,
                            rationale=(
                                f"Quote syntax differential: {label_desc} returned HTTP 500 while "
                                "escaped quote ('') returned HTTP 200"
                            ),
                            evidences=(resp.evidence, ctrl.evidence),
                        ),
                    )

        return ()


class XSSCanaryDetector:
    """Lightweight Reflected XSS canary checking unencoded HTML reflection."""

    detector_id: str = "xss_canary"

    async def probe(
        self,
        *,
        endpoint: EndpointDefinition,
        candidate: InputCandidate,
        baseline: CanaryBaseline,
        client: CanaryProbeClient,
    ) -> Sequence[CanarySignalRecord]:
        if (
            baseline.status_code < 300
            and baseline.content_type is not None
            and not _is_html_content_type(baseline.content_type)
        ):
            return ()

        resp = await _send_input_probe(
            endpoint,
            candidate,
            client,
            value=XSS_CANARY_PAYLOAD,
            payload_summary="xss_unencoded_marker",
        )
        if resp is None:
            return ()

        if not _is_html_content_type(resp.headers.get("content-type")):
            return ()

        matched_marker = next(
            (
                marker
                for marker in _XSS_UNENCODED_MARKERS
                if marker in resp.body_text and marker not in baseline.body_excerpt
            ),
            None,
        )
        if matched_marker is None:
            return ()

        return (
            _make_signal_record(
                detector_id=self.detector_id,
                category=VulnerabilityCategory.XSS,
                endpoint=endpoint,
                candidate=candidate,
                confidence=ConfidenceLevel.MEDIUM,
                rationale=(
                    f"Unencoded XSS canary marker {matched_marker!r} reflected in HTML response"
                ),
                evidences=(resp.evidence,),
            ),
        )


_SSTI_PROBE_PAIRS: tuple[tuple[str, str, str, str], ...] = (
    ("{{7*7}}", "49", "{{7*8}}", "56"),
    ("${7*7}", "49", "${7*8}", "56"),
    ("#{7*7}", "49", "#{7*8}", "56"),
)


class SSTICanaryDetector:
    """Lightweight SSTI canary requiring two independent math evaluations without echo."""

    detector_id: str = "ssti_canary"

    async def probe(
        self,
        *,
        endpoint: EndpointDefinition,
        candidate: InputCandidate,
        baseline: CanaryBaseline,
        client: CanaryProbeClient,
    ) -> Sequence[CanarySignalRecord]:
        if re.search(r"(?<!\d)49(?!\d)", baseline.body_excerpt) or re.search(
            r"(?<!\d)56(?!\d)", baseline.body_excerpt
        ):
            return ()

        for expr1, expected1, expr2, expected2 in _SSTI_PROBE_PAIRS:
            if client.remaining_input_budget < 2 or client.remaining_total_budget < 2:
                break

            resp1 = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value=expr1,
                payload_summary=f"ssti_probe_1:{expr1}",
            )
            if resp1 is None:
                break

            pat1 = re.compile(rf"(?<!\d){re.escape(expected1)}(?!\d)")
            pat2 = re.compile(rf"(?<!\d){re.escape(expected2)}(?!\d)")
            if (
                not pat1.search(resp1.body_text)
                or pat2.search(resp1.body_text)
                or pat1.search(baseline.body_excerpt)
                or expr1 in resp1.body_text
            ):
                continue

            resp2 = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value=expr2,
                payload_summary=f"ssti_probe_2:{expr2}",
            )
            if resp2 is None:
                break

            if (
                resp2.body_sha256 != resp1.body_sha256
                and pat2.search(resp2.body_text)
                and not pat1.search(resp2.body_text)
                and not pat2.search(baseline.body_excerpt)
                and expr2 not in resp2.body_text
            ):
                return (
                    _make_signal_record(
                        detector_id=self.detector_id,
                        category=VulnerabilityCategory.SSTI,
                        endpoint=endpoint,
                        candidate=candidate,
                        confidence=ConfidenceLevel.MEDIUM,
                        rationale=(
                            f"Dual template expression evaluation confirmed ({expr1}->{expected1} "
                            f"and {expr2}->{expected2})"
                        ),
                        evidences=(resp1.evidence, resp2.evidence),
                    ),
                )

        return ()


class CRLFCanaryDetector:
    """Lightweight CRLF/Header Injection canary checking response headers only."""

    detector_id: str = "crlf_canary"

    async def probe(
        self,
        *,
        endpoint: EndpointDefinition,
        candidate: InputCandidate,
        baseline: CanaryBaseline,
        client: CanaryProbeClient,
    ) -> Sequence[CanarySignalRecord]:
        if candidate.location == InputLocation.HEADER:
            return ()
        if baseline.headers.get("x-wsc-canary", "").strip() == "1":
            return ()

        if candidate.location == InputLocation.QUERY:
            raw_q = f"{quote(candidate.parameter_name, safe='')}=wsc%0d%0aX-Wsc-Canary:1"
            resp = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value="wsc%0d%0aX-Wsc-Canary:1",
                raw_query_override=raw_q,
                payload_summary="crlf_query_header_probe",
            )
        else:
            resp = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value="wsc\r\nX-Wsc-Canary: 1",
                payload_summary="crlf_body_header_probe",
            )

        if resp is None:
            return ()

        if resp.headers.get("x-wsc-canary", "").strip() != "1":
            return ()

        return (
            _make_signal_record(
                detector_id=self.detector_id,
                category=VulnerabilityCategory.CRLF_INJECTION,
                endpoint=endpoint,
                candidate=candidate,
                confidence=ConfidenceLevel.MEDIUM,
                rationale="Injected response header X-Wsc-Canary: 1 observed",
                evidences=(resp.evidence,),
            ),
        )


class NoSQLiCanaryDetector:
    """Lightweight NoSQL $ne operator injection canary for QUERY and JSON_BODY inputs."""

    detector_id: str = "nosqli_canary"

    async def probe(
        self,
        *,
        endpoint: EndpointDefinition,
        candidate: InputCandidate,
        baseline: CanaryBaseline,
        client: CanaryProbeClient,
    ) -> Sequence[CanarySignalRecord]:
        if candidate.location not in {InputLocation.QUERY, InputLocation.JSON_BODY}:
            return ()
        if client.remaining_input_budget < 3 or client.remaining_total_budget < 3:
            return ()

        miss1 = await _send_input_probe(
            endpoint,
            candidate,
            client,
            value="wsc_nonexistent_9z",
            payload_summary="nosqli_control_miss_1",
        )
        if miss1 is None:
            return ()

        if candidate.location == InputLocation.QUERY:
            ne_resp = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value="wsc_nonexistent_9z",
                extra_params={f"{candidate.parameter_name}[$ne]": "wsc_nonexistent_9z"},
                payload_summary="nosqli_query_ne_probe",
            )
        else:
            ne_resp = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value="wsc_nonexistent_9z",
                json_override={candidate.parameter_name: {"$ne": "wsc_nonexistent_9z"}},
                payload_summary="nosqli_json_ne_probe",
            )

        if ne_resp is None:
            return ()

        if ne_resp.status_code != 200 or ne_resp.body_sha256 == miss1.body_sha256:
            return ()

        auth_bypass_diff = miss1.status_code in {401, 403, 404}
        expansion_diff = miss1.status_code == 200 and ne_resp.body_length > miss1.body_length + 10
        if not (auth_bypass_diff or expansion_diff):
            return ()

        if candidate.location == InputLocation.QUERY:
            eq_ctrl = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value="wsc_nonexistent_9z",
                extra_params={f"{candidate.parameter_name}[$eq]": "wsc_nonexistent_9z"},
                payload_summary="nosqli_query_eq_control",
            )
        else:
            eq_ctrl = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value="wsc_nonexistent_9z",
                json_override={candidate.parameter_name: {"$eq": "wsc_nonexistent_9z"}},
                payload_summary="nosqli_json_eq_control",
            )

        if eq_ctrl is None:
            return ()
        if (
            eq_ctrl.status_code != miss1.status_code
            or eq_ctrl.body_sha256 != miss1.body_sha256
            or ne_resp.body_sha256 == eq_ctrl.body_sha256
        ):
            return ()

        return (
            _make_signal_record(
                detector_id=self.detector_id,
                category=VulnerabilityCategory.NOSQL_INJECTION,
                endpoint=endpoint,
                candidate=candidate,
                confidence=ConfidenceLevel.MEDIUM,
                rationale=(
                    "NoSQL $ne operator differential: stable $eq/string control miss differed "
                    f"from $ne HTTP 200 response (miss={miss1.status_code}/{miss1.body_length}B, "
                    f"$ne=200/{ne_resp.body_length}B)"
                ),
                evidences=(miss1.evidence, ne_resp.evidence, eq_ctrl.evidence),
            ),
        )


_CMDI_PROBE_PAIRS: tuple[tuple[str, str, str, str], ...] = (
    ("; echo $((137*73))", "10001", "; echo $((139*71))", "9869"),
    ("$(echo $((137*73)))", "10001", "$(echo $((139*71)))", "9869"),
)


class CMDiCanaryDetector:
    """Lightweight non-blind OS Command Injection canary using dual shell arithmetic probes."""

    detector_id: str = "cmdi_canary"

    async def probe(
        self,
        *,
        endpoint: EndpointDefinition,
        candidate: InputCandidate,
        baseline: CanaryBaseline,
        client: CanaryProbeClient,
    ) -> Sequence[CanarySignalRecord]:
        if re.search(r"(?<!\d)10001(?!\d)", baseline.body_excerpt) or re.search(
            r"(?<!\d)9869(?!\d)", baseline.body_excerpt
        ):
            return ()

        for expr1, expected1, expr2, expected2 in _CMDI_PROBE_PAIRS:
            if client.remaining_input_budget < 2 or client.remaining_total_budget < 2:
                break

            resp1 = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value=expr1,
                payload_summary=f"cmdi_probe_1:{expr1}",
            )
            if resp1 is None:
                break

            pat1 = re.compile(rf"(?<!\d){re.escape(expected1)}(?!\d)")
            pat2 = re.compile(rf"(?<!\d){re.escape(expected2)}(?!\d)")
            if (
                resp1.status_code >= 500
                or not pat1.search(resp1.body_text)
                or pat2.search(resp1.body_text)
                or pat1.search(baseline.body_excerpt)
                or expr1 in resp1.body_text
            ):
                continue

            resp2 = await _send_input_probe(
                endpoint,
                candidate,
                client,
                value=expr2,
                payload_summary=f"cmdi_probe_2:{expr2}",
            )
            if resp2 is None:
                break

            if (
                resp2.status_code < 500
                and resp2.body_sha256 != resp1.body_sha256
                and pat2.search(resp2.body_text)
                and not pat1.search(resp2.body_text)
                and not pat2.search(baseline.body_excerpt)
                and expr2 not in resp2.body_text
            ):
                return (
                    _make_signal_record(
                        detector_id=self.detector_id,
                        category=VulnerabilityCategory.OS_COMMAND_INJECTION,
                        endpoint=endpoint,
                        candidate=candidate,
                        confidence=ConfidenceLevel.MEDIUM,
                        rationale=(
                            f"Dual shell arithmetic evaluation confirmed ({expr1}->{expected1} "
                            f"and {expr2}->{expected2})"
                        ),
                        evidences=(resp1.evidence, resp2.evidence),
                    ),
                )

        return ()


def build_default_a05_canary_detectors() -> tuple[CanaryDetector, ...]:
    """Return the default ordered tuple of Stage 8 lightweight A05 canary detectors."""
    return (
        SQLiCanaryDetector(),
        XSSCanaryDetector(),
        SSTICanaryDetector(),
        CRLFCanaryDetector(),
        NoSQLiCanaryDetector(),
        CMDiCanaryDetector(),
    )


__all__ = [
    "DBMS_ERROR_SIGNATURES",
    "XSS_CANARY_PAYLOAD",
    "CMDiCanaryDetector",
    "CRLFCanaryDetector",
    "NoSQLiCanaryDetector",
    "SQLiCanaryDetector",
    "SSTICanaryDetector",
    "XSSCanaryDetector",
    "build_default_a05_canary_detectors",
]
