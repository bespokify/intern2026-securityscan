"""Unified Security Scanner finding model and source-layer mappers (Stage 1)."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

from pydantic import Field

from websecuritycheck.analysis.auth_guard.models import AuthGuardSurfaceRecord
from websecuritycheck.analysis.misconfig.models import MisconfigAuditRecord
from websecuritycheck.analysis.secrets.models import SecretFindingRecord
from websecuritycheck.domain.models import StrictModel
from websecuritycheck.policy.redaction import redact_text, redact_url

if TYPE_CHECKING:
    from websecuritycheck.results.predeploy import (
        ConfigFinding,
        ConfirmedFinding,
        PotentialFinding,
    )

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ConfidenceRank = Literal["CONFIRMED", "HIGH", "MEDIUM", "LOW"]

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

CONFIDENCE_RANK: dict[str, int] = {
    "CONFIRMED": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

_A05_CWE_MAP: dict[str, str] = {
    "SQL_INJECTION": "CWE-89",
    "SQLI": "CWE-89",
    "XSS": "CWE-79",
    "REFLECTED_XSS": "CWE-79",
    "DOM_XSS": "CWE-79",
    "OS_COMMAND_INJECTION": "CWE-78",
    "COMMAND_INJECTION": "CWE-78",
    "CMDI": "CWE-78",
    "CODE_INJECTION": "CWE-94",
    "CRLF_INJECTION": "CWE-93",
    "SSTI": "CWE-1336",
    "NOSQL_INJECTION": "CWE-943",
    "NOSQLI": "CWE-943",
}

_A05_REMEDIATION_MAP: dict[str, str] = {
    "SQL_INJECTION": (
        "Use parameterized queries / prepared statements instead of string concatenation."
    ),
    "XSS": (
        "Apply context-aware output encoding and avoid injecting untrusted input into HTML/DOM."
    ),
    "OS_COMMAND_INJECTION": (
        "Avoid invoking a shell with user input; use argv arrays "
        "(e.g. subprocess.run([...], shell=False))."
    ),
    "CODE_INJECTION": (
        "Never pass untrusted input to eval/exec/Function; use safe parsers or allowlists."
    ),
    "CRLF_INJECTION": (
        "Strip CR (\\r) and LF (\\n) characters before setting HTTP response headers."
    ),
    "SSTI": (
        "Pass user input as template context variables rather than rendering it as a template."
    ),
    "NOSQL_INJECTION": (
        "Validate and cast input types (e.g. str) and reject MongoDB operator keys ($ne, $gt)."
    ),
}

_MISCONFIG_CWE_MAP: dict[str, str] = {
    "DEBUG_MODE_ENABLED": "CWE-489",
    "JWT_WEAK_CONFIG": "CWE-347",
    "JWT_HARDCODED_SECRET": "CWE-347",
    "STACKTRACE_EXPOSED": "CWE-209",
    "EXPRESS_STACKTRACE_LEAK": "CWE-209",
    "VERBOSE_ERROR": "CWE-209",
    "INSECURE_SESSION_COOKIE": "CWE-614",
    "CORS_WILDCARD_CREDENTIALS": "CWE-942",
    "CORS_CREDENTIAL_REFLECTION": "CWE-942",
    "CORS_MISCONFIGURATION": "CWE-942",
    "EXPOSED_ENV_FILE": "CWE-538",
    "EXPOSED_GIT_DIR": "CWE-538",
    "EXPOSED_GIT_HEAD": "CWE-538",
    "EXPOSED_API_DOCS": "CWE-538",
    "GRAPHQL_INTROSPECTION_ENABLED": "CWE-538",
}

_MISCONFIG_REMEDIATION_MAP: dict[str, str] = {
    "DEBUG_MODE_ENABLED": (
        "Disable debug mode in production and default DEBUG env flags to False."
    ),
    "JWT_WEAK_CONFIG": (
        "Enforce signature verification with an explicit strong algorithm (HS256/RS256) "
        "and an env-loaded secret."
    ),
    "JWT_HARDCODED_SECRET": "Move JWT signing secrets to environment variables / secret manager.",
    "STACKTRACE_EXPOSED": (
        "Return generic error responses to clients and log stack traces server-side only."
    ),
    "EXPRESS_STACKTRACE_LEAK": (
        "Return generic error responses to clients and log stack traces server-side only."
    ),
    "INSECURE_SESSION_COOKIE": (
        "Set HttpOnly=True, Secure=True, and SameSite=Lax/Strict on session cookies."
    ),
    "CORS_WILDCARD_CREDENTIALS": (
        "Restrict Access-Control-Allow-Origin to an explicit allowlist when credentials are on."
    ),
    "CORS_CREDENTIAL_REFLECTION": (
        "Restrict Access-Control-Allow-Origin to an explicit allowlist when credentials are on."
    ),
    "EXPOSED_ENV_FILE": (
        "Block access to dotfiles (/.env*) in web server config and rotate exposed credentials."
    ),
    "EXPOSED_GIT_DIR": "Deny HTTP access to /.git/ in reverse proxy / web server configuration.",
    "EXPOSED_GIT_HEAD": "Deny HTTP access to /.git/ in reverse proxy / web server configuration.",
    "EXPOSED_API_DOCS": "Disable or protect Swagger/OpenAPI documentation endpoints in production.",
    "GRAPHQL_INTROSPECTION_ENABLED": "Disable GraphQL introspection in production environments.",
}

_SENSITIVE_AUTH_PATH_TOKENS: tuple[str, ...] = (
    "/admin",
    "/billing",
    "/export",
    "/internal",
    "/payment",
    "/roles",
    "/permissions",
    "/users",
    "/config",
    "/settings",
)

_HTTP_METHOD_RE = re.compile(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(.+)$", re.IGNORECASE)
_INLINE_URL_RE = re.compile(r"https?://[^\s)\"'>]+")
_VALID_CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)


def normalize_severity(value: str | None, default: SeverityLevel = "MEDIUM") -> SeverityLevel:
    raw = (value or "").strip().upper()
    if raw in SEVERITY_RANK:
        return raw  # type: ignore[return-value]
    return default


def normalize_confidence(value: str | None, default: ConfidenceRank = "MEDIUM") -> ConfidenceRank:
    raw = (value or "").strip().upper()
    if raw in CONFIDENCE_RANK:
        return raw  # type: ignore[return-value]
    return default


def normalize_endpoint_parts(endpoint: str | None) -> tuple[str, str]:
    """Extract canonical (METHOD, PATH) from an endpoint string or URL."""
    if not endpoint:
        return ("", "")
    text = endpoint.strip()
    match = _HTTP_METHOD_RE.match(text)
    if match:
        method = match.group(1).upper()
        target = match.group(2).strip()
    else:
        method = ""
        target = text
    if "://" in target:
        try:
            parsed = urlsplit(target)
            path = parsed.path or "/"
        except ValueError:
            after_scheme = target.split("://", 1)[1]
            slash_idx = after_scheme.find("/")
            raw_path = after_scheme[slash_idx:] if slash_idx != -1 else "/"
            path = raw_path.split("?", 1)[0]
    else:
        path = target.split("?", 1)[0]
    path = "/" + path.strip("/") if path.strip("/") else "/"
    return (method, path.casefold())


def normalize_category(category: str | None) -> str:
    raw = (category or "UNKNOWN").strip().upper().replace("-", "_").replace(" ", "_")
    aliases = {
        "SQLI": "SQL_INJECTION",
        "REFLECTED_XSS": "XSS",
        "DOM_XSS": "XSS",
        "COMMAND_INJECTION": "OS_COMMAND_INJECTION",
        "CMDI": "OS_COMMAND_INJECTION",
        "NOSQLI": "NOSQL_INJECTION",
    }
    return aliases.get(raw, raw)


def compute_finding_id(
    *,
    category: str,
    location_key: str,
    parameter: str | None = None,
    rule_id: str | None = None,
) -> str:
    """Compute a deterministic, baseline-stable fingerprint (``UF-<12 hex>``)."""
    canonical = "|".join(
        [
            normalize_category(category),
            (rule_id or "").strip().upper(),
            location_key.strip().casefold(),
            (parameter or "").strip().casefold(),
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    return f"UF-{digest}"


class UnifiedFinding(StrictModel):
    """Single canonical security finding model across all WebSecuritySDK layers."""

    finding_id: str = Field(min_length=1)
    source_layers: tuple[str, ...] = Field(min_length=1)
    owasp_category: str = Field(min_length=1)
    cwe_id: str = Field(min_length=1)
    severity: SeverityLevel = "MEDIUM"
    confidence: ConfidenceRank = "MEDIUM"
    title: str = Field(min_length=1)
    location: str = Field(min_length=1)
    evidence_excerpt: str = Field(default="", max_length=512)
    remediation: str = Field(min_length=1)

    # Structured metadata for dedup, filtering, baseline, and SARIF
    rule_id: str = ""
    category: str = ""
    file_path: str | None = None
    line: int | None = Field(default=None, ge=1)
    endpoint: str | None = None
    parameter: str | None = None
    route_group_prefix: str | None = None
    is_deploy_blocker: bool = False


def _safe_redact_url(target: str) -> str:
    if "://" not in target:
        return redact_text(target, max_chars=max(len(target), 500))
    stripped = target.strip()
    if stripped.startswith(("http://", "https://")) and not any(ch.isspace() for ch in stripped):
        try:
            return redact_url(stripped)
        except ValueError:
            return redact_text(stripped, max_chars=max(len(stripped), 500))
    return redact_inline_text(target, max_chars=max(len(target), 500))


def _replace_inline_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    trimmed = raw.rstrip(".,;:!?")
    suffix = raw[len(trimmed) :]
    try:
        return redact_url(trimmed) + suffix
    except ValueError:
        return redact_text(trimmed, max_chars=max(len(trimmed), 500)) + suffix


def redact_inline_text(text: str, *, max_chars: int = 500) -> str:
    """Redact inline URL credentials/query secrets and token/header secrets in text."""
    if not text:
        return ""
    scrubbed = _INLINE_URL_RE.sub(_replace_inline_url, text)
    return redact_text(scrubbed, max_chars=max_chars)


def redact_endpoint(endpoint: str | None) -> str:
    """Redact credentials and query secrets from an endpoint string (idempotent)."""
    if not endpoint:
        return ""
    text = endpoint.strip()
    match = _HTTP_METHOD_RE.match(text)
    if match:
        method = match.group(1).upper()
        target = match.group(2).strip()
        return f"{method} {_safe_redact_url(target)}"
    return _safe_redact_url(text)


def _format_location(
    *,
    file_path: str | None = None,
    line: int | None = None,
    endpoint: str | None = None,
) -> str:
    file_part = f"{file_path}:{line}" if (file_path and line) else (file_path or "")
    ep_part = redact_endpoint(endpoint)
    if file_part and ep_part:
        return f"{file_part} ({ep_part})"
    return file_part or ep_part or "unknown"


def is_sensitive_auth_path(path: str) -> bool:
    lowered = path.casefold()
    return any(tok in lowered for tok in _SENSITIVE_AUTH_PATH_TOKENS)


def map_confirmed_to_unified(item: ConfirmedFinding) -> UnifiedFinding:
    """Map an M3 proof-verified ConfirmedFinding into UnifiedFinding."""
    cat = normalize_category(item.category)
    is_unauth = item.source.upper() == "UNAUTH_ACCESS_CHECK" or cat == "BROKEN_ACCESS_CONTROL"
    if is_unauth:
        source_layer = "AUTH_M3_UNAUTH"
        owasp = "OWASP A01:2025 Broken Access Control"
        cwe = "CWE-306"
        remediation = (
            "Enforce authentication middleware/dependencies on this endpoint and deny "
            "unauthenticated or invalid-token requests with HTTP 401/403."
        )
        rule_id = "UNAUTH_ACCESS_CHECK"
    else:
        source_layer = "M3_CONFIRMED"
        owasp = "OWASP A05:2025 Injection"
        explicit_cwe = (item.cwe or "").strip().upper()
        if _VALID_CWE_RE.fullmatch(explicit_cwe) and explicit_cwe != "CWE-74":
            cwe = explicit_cwe
        else:
            cwe = _A05_CWE_MAP.get(
                cat, explicit_cwe if _VALID_CWE_RE.fullmatch(explicit_cwe) else "CWE-74"
            )
        remediation = _A05_REMEDIATION_MAP.get(
            cat, "Validate, sanitize, and parameterize all untrusted inputs before reaching sinks."
        )
        rule_id = cat

    method, norm_path = normalize_endpoint_parts(item.endpoint)
    loc_key = f"{method}:{norm_path}" if norm_path else (item.file_path or item.endpoint)
    safe_ep = redact_endpoint(item.endpoint)
    location = _format_location(file_path=item.file_path, line=item.line, endpoint=safe_ep)
    param_suffix = f" (param `{item.parameter}`)" if item.parameter else ""
    return UnifiedFinding(
        finding_id=compute_finding_id(
            category=cat,
            location_key=loc_key,
            parameter=item.parameter,
            rule_id=rule_id,
        ),
        source_layers=(source_layer,),
        owasp_category=owasp,
        cwe_id=cwe,
        severity=normalize_severity(item.severity, default="HIGH"),
        confidence="CONFIRMED",
        title=f"Confirmed {cat.replace('_', ' ').title()}{param_suffix}",
        location=location,
        evidence_excerpt=redact_text(item.proof_summary, max_chars=490),
        remediation=remediation,
        rule_id=rule_id,
        category=cat,
        file_path=item.file_path,
        line=item.line,
        endpoint=safe_ep,
        parameter=item.parameter,
        is_deploy_blocker=True,
    )


def map_potential_to_unified(item: PotentialFinding) -> UnifiedFinding:
    """Map an unverified Canary or M2 SAST PotentialFinding into UnifiedFinding."""
    cat = normalize_category(item.category)
    src_upper = item.source.upper()
    if "CANARY" in src_upper:
        layer = "CANARY"
        conf = normalize_confidence(item.confidence, default="MEDIUM")
        if CONFIDENCE_RANK[conf] < CONFIDENCE_RANK["MEDIUM"]:
            conf = "MEDIUM"
    elif "STATIC" in src_upper or "SAST" in src_upper or "M2" in src_upper:
        layer = "M2_SAST"
        conf = normalize_confidence(item.confidence, default="MEDIUM")
        if CONFIDENCE_RANK[conf] < CONFIDENCE_RANK["MEDIUM"]:
            conf = "MEDIUM"
    else:
        layer = src_upper or "POTENTIAL"
        conf = normalize_confidence(item.confidence, default="LOW")

    cwe = _A05_CWE_MAP.get(cat, "CWE-74")
    method, norm_path = normalize_endpoint_parts(item.endpoint)
    loc_key = f"{method}:{norm_path}" if norm_path else (item.file_path or item.endpoint)
    safe_ep = redact_endpoint(item.endpoint)
    location = _format_location(file_path=item.file_path, line=item.line, endpoint=safe_ep)
    param_suffix = f" (param `{item.parameter}`)" if item.parameter else ""
    return UnifiedFinding(
        finding_id=compute_finding_id(
            category=cat,
            location_key=loc_key,
            parameter=item.parameter,
            rule_id=cat,
        ),
        source_layers=(layer,),
        owasp_category="OWASP A05:2025 Injection",
        cwe_id=cwe,
        severity="MEDIUM",
        confidence=conf,
        title=f"Potential {cat.replace('_', ' ').title()}{param_suffix}",
        location=location,
        evidence_excerpt=redact_text(item.rationale, max_chars=490),
        remediation=_A05_REMEDIATION_MAP.get(
            cat, "Review dataflow from untrusted input to sink and apply parameterized APIs."
        ),
        rule_id=cat,
        category=cat,
        file_path=item.file_path,
        line=item.line,
        endpoint=safe_ep,
        parameter=item.parameter,
        is_deploy_blocker=False,
    )


def map_secret_to_unified(item: SecretFindingRecord) -> UnifiedFinding:
    """Map a hard-masked SecretFindingRecord into UnifiedFinding."""
    if item.is_test_or_example_path:
        severity: SeverityLevel = "INFO"
        confidence: ConfidenceRank = "LOW"
        blocker = False
        title = f"Test/Example Secret Pattern ({item.detector_id})"
    else:
        severity = normalize_severity(item.severity, default="HIGH")
        confidence = "HIGH"
        blocker = True
        title = f"Hardcoded Secret Detected ({item.detector_id})"

    location = f"{item.file_path}:{item.line}"
    evidence = f"preview={item.masked_preview} (entropy={item.entropy})"
    rule_id = f"SECRET:{item.detector_id}"
    return UnifiedFinding(
        finding_id=compute_finding_id(
            category="SECRETS",
            location_key=location,
            rule_id=rule_id,
        ),
        source_layers=("SECRETS",),
        owasp_category="OWASP A02:2025 Security Misconfiguration / Secrets",
        cwe_id="CWE-798",
        severity=severity,
        confidence=confidence,
        title=title,
        location=location,
        evidence_excerpt=evidence[:512],
        remediation=(
            "Remove the hardcoded credential from source control, load it from environment "
            "variables or a secret manager, and rotate the exposed key immediately."
        ),
        rule_id=rule_id,
        category="SECRETS",
        file_path=item.file_path,
        line=item.line,
        is_deploy_blocker=blocker,
    )


def map_auth_guard_to_unified(item: AuthGuardSurfaceRecord) -> UnifiedFinding:
    """Map a static AuthGuardSurfaceRecord anomaly into UnifiedFinding."""
    sensitive = is_sensitive_auth_path(item.path)
    severity: SeverityLevel = "HIGH" if sensitive else "MEDIUM"
    confidence: ConfidenceRank = "MEDIUM" if sensitive else "LOW"
    endpoint = f"{item.method.upper()} {item.path}"
    location = _format_location(
        file_path=item.file_path,
        line=item.start_line,
        endpoint=endpoint,
    )
    return UnifiedFinding(
        finding_id=compute_finding_id(
            category="MISSING_AUTH_GUARD",
            location_key=f"{item.method.upper()}:{item.path.casefold()}",
            rule_id="AUTH_GUARD_MISSING",
        ),
        source_layers=("AUTH_STATIC",),
        owasp_category="OWASP A01:2025 Broken Access Control",
        cwe_id="CWE-306",
        severity=severity,
        confidence=confidence,
        title=f"Missing Auth Middleware on {endpoint}",
        location=location,
        evidence_excerpt=redact_text(
            f"Route group `{item.route_group_prefix}` has "
            f"{item.route_group_auth_ratio:.0%} authenticated sibling routes, "
            f"but `{endpoint}` lacks auth middleware.",
            max_chars=490,
        ),
        remediation=(
            "Attach the route group's authentication/authorization middleware or explicitly "
            "mark the route as intentionally public."
        ),
        rule_id="AUTH_GUARD_MISSING",
        category="MISSING_AUTH_GUARD",
        file_path=item.file_path,
        line=item.start_line,
        endpoint=endpoint,
        route_group_prefix=item.route_group_prefix,
        is_deploy_blocker=False,
    )


def map_misconfig_to_unified(item: MisconfigAuditRecord) -> UnifiedFinding:
    """Map a static or dynamic MisconfigAuditRecord into UnifiedFinding."""
    cat = normalize_category(item.category)
    is_dynamic = item.source == "DYNAMIC_PROBE"
    layer = "MISCONFIG_DYNAMIC" if is_dynamic else "MISCONFIG_STATIC"
    cwe = _MISCONFIG_CWE_MAP.get(cat, "CWE-16")
    confidence: ConfidenceRank = "HIGH" if (is_dynamic or item.is_deploy_blocker) else "MEDIUM"

    file_path = None if is_dynamic else item.target_or_file
    endpoint = _safe_redact_url(item.target_or_file) if is_dynamic else None
    location = _format_location(file_path=file_path, line=item.line, endpoint=endpoint)
    evidence = redact_text(item.evidence_excerpt or item.detail or item.title, max_chars=490)

    return UnifiedFinding(
        finding_id=compute_finding_id(
            category=cat,
            location_key=location,
            rule_id=cat,
        ),
        source_layers=(layer,),
        owasp_category="OWASP A02:2025 Security Misconfiguration",
        cwe_id=cwe,
        severity=normalize_severity(item.severity, default="MEDIUM"),
        confidence=confidence,
        title=item.title,
        location=location,
        evidence_excerpt=evidence,
        remediation=_MISCONFIG_REMEDIATION_MAP.get(
            cat,
            "Harden the application/server configuration according to OWASP security defaults.",
        ),
        rule_id=cat,
        category=cat,
        file_path=file_path,
        line=item.line,
        endpoint=endpoint,
        is_deploy_blocker=item.is_deploy_blocker,
    )


def map_config_to_unified(item: ConfigFinding, *, target_url: str) -> UnifiedFinding:
    """Map a passive ConfigFinding into UnifiedFinding."""
    safe_target = _safe_redact_url(target_url)
    rule_id = f"CONFIG:{item.check.upper()}"
    return UnifiedFinding(
        finding_id=compute_finding_id(
            category="WEB_CONFIG",
            location_key=f"{safe_target}|{item.check}|{item.title}",
            rule_id=rule_id,
        ),
        source_layers=("CONFIG_PASSIVE",),
        owasp_category="OWASP A02:2025 Security Misconfiguration",
        cwe_id="CWE-16",
        severity=normalize_severity(item.severity, default="LOW"),
        confidence="MEDIUM",
        title=item.title,
        location=safe_target,
        evidence_excerpt=redact_text(item.detail or item.title, max_chars=490),
        remediation="Configure recommended HTTP security headers and TLS/cookie hardening.",
        rule_id=rule_id,
        category="WEB_CONFIG",
        endpoint=safe_target,
        is_deploy_blocker=False,
    )


def sort_unified_findings(findings: Iterable[UnifiedFinding]) -> tuple[UnifiedFinding, ...]:
    """Sort UnifiedFindings deterministically from CRITICAL -> INFO, then highest confidence."""
    return tuple(
        sorted(
            findings,
            key=lambda f: (
                SEVERITY_RANK.get(f.severity, 99),
                CONFIDENCE_RANK.get(f.confidence, 99),
                f.cwe_id,
                f.location,
                f.finding_id,
            ),
        )
    )


_LAYER_PRIORITY: dict[str, int] = {
    "M3_CONFIRMED": 0,
    "AUTH_M3_UNAUTH": 1,
    "CANARY": 2,
    "M2_SAST": 3,
    "SECRETS": 4,
    "AUTH_STATIC": 5,
    "MISCONFIG_DYNAMIC": 6,
    "MISCONFIG_STATIC": 7,
    "CONFIG_PASSIVE": 8,
}

_DEDUP_ENDPOINT_LAYERS = frozenset(
    {"M3_CONFIRMED", "CANARY", "M2_SAST", "AUTH_M3_UNAUTH", "AUTH_STATIC"}
)


def _dedup_key(f: UnifiedFinding) -> tuple[str, ...]:
    if f.endpoint and any(layer in _DEDUP_ENDPOINT_LAYERS for layer in f.source_layers):
        method, norm_path = normalize_endpoint_parts(f.endpoint)
        if norm_path:
            cat = normalize_category(f.category)
            if cat in {"MISSING_AUTH_GUARD", "BROKEN_ACCESS_CONTROL"}:
                cat = "AUTH_ACCESS_CONTROL"
            return ("EP", method, norm_path, (f.parameter or "").strip().casefold(), cat)
    return ("ID", f.finding_id)


def deduplicate_unified_findings(
    findings: Iterable[UnifiedFinding],
) -> tuple[UnifiedFinding, ...]:
    """Merge cross-layer findings on the same (method, path, parameter, category)."""
    groups: dict[tuple[str, ...], list[UnifiedFinding]] = {}
    for item in findings:
        groups.setdefault(_dedup_key(item), []).append(item)

    # Merge methodless endpoint groups ("EP", "", path, param, cat) into matching
    # method-bearing groups when a single concrete HTTP method exists for that tuple.
    methodless_keys = [k for k in list(groups) if k[0] == "EP" and k[1] == ""]
    for m_key in methodless_keys:
        _, _, norm_path, param, cat = m_key
        candidates = [
            k
            for k in groups
            if k[0] == "EP"
            and k[1] != ""
            and k[2] == norm_path
            and k[3] == param
            and k[4] == cat
        ]
        if len(candidates) == 1:
            groups[candidates[0]].extend(groups.pop(m_key))

    merged_list: list[UnifiedFinding] = []
    for group in groups.values():
        if len(group) == 1:
            merged_list.append(group[0])
            continue

        ordered = sorted(
            group,
            key=lambda f: (
                CONFIDENCE_RANK.get(f.confidence, 99),
                SEVERITY_RANK.get(f.severity, 99),
                min((_LAYER_PRIORITY.get(ly, 99) for ly in f.source_layers), default=99),
            ),
        )
        primary = ordered[0]
        layers_set = {ly for f in ordered for ly in f.source_layers}
        merged_layers = tuple(
            sorted(layers_set, key=lambda ly: (_LAYER_PRIORITY.get(ly, 99), ly))
        )

        best_severity = min(
            (f.severity for f in ordered),
            key=lambda s: SEVERITY_RANK.get(s, 99),
        )
        best_confidence = min(
            (f.confidence for f in ordered),
            key=lambda c: CONFIDENCE_RANK.get(c, 99),
        )
        if (
            best_confidence != "CONFIRMED"
            and "M2_SAST" in layers_set
            and "CANARY" in layers_set
        ):
            best_confidence = "HIGH"

        # Keep (file_path, line) paired from the same finding; prefer one with both set.
        src_with_line = next(
            (f for f in ordered if f.file_path and f.line is not None),
            None,
        )
        src_with_file = src_with_line or next((f for f in ordered if f.file_path), None)
        file_path = src_with_file.file_path if src_with_file else None
        line = src_with_file.line if src_with_file else None

        # Prefer an endpoint with an explicit HTTP method when available.
        ep_with_method = next(
            (f.endpoint for f in ordered if f.endpoint and normalize_endpoint_parts(f.endpoint)[0]),
            None,
        )
        endpoint = ep_with_method or next((f.endpoint for f in ordered if f.endpoint), None)
        location = _format_location(file_path=file_path, line=line, endpoint=endpoint)

        excerpts: list[str] = []
        for f in ordered:
            snippet = f.evidence_excerpt.strip()
            if snippet and snippet not in excerpts:
                excerpts.append(snippet)
        combined_evidence = redact_text(" | ".join(excerpts), max_chars=490)

        merged_list.append(
            primary.model_copy(
                update={
                    "source_layers": merged_layers,
                    "severity": best_severity,
                    "confidence": best_confidence,
                    "location": location,
                    "file_path": file_path,
                    "line": line,
                    "endpoint": endpoint,
                    "evidence_excerpt": combined_evidence,
                    "is_deploy_blocker": any(f.is_deploy_blocker for f in ordered),
                }
            )
        )

    return sort_unified_findings(merged_list)


def group_static_auth_guard_findings(
    findings: Iterable[UnifiedFinding],
) -> tuple[UnifiedFinding, ...]:
    """Group non-sensitive unverified static AuthGuard findings by route_group_prefix."""
    kept: list[UnifiedFinding] = []
    by_prefix: dict[str, list[UnifiedFinding]] = {}

    for item in findings:
        if (
            item.source_layers == ("AUTH_STATIC",)
            and item.confidence == "LOW"
            and item.route_group_prefix
        ):
            by_prefix.setdefault(item.route_group_prefix, []).append(item)
        else:
            kept.append(item)

    for prefix, group in by_prefix.items():
        if len(group) < 2:
            kept.extend(group)
            continue
        first = group[0]
        sample_routes = [f.endpoint or f.location for f in group[:5]]
        extra = f" (+{len(group) - 5} more)" if len(group) > 5 else ""
        file_hint = first.file_path or prefix
        kept.append(
            UnifiedFinding(
                finding_id=compute_finding_id(
                    category="MISSING_AUTH_GUARD_GROUP",
                    location_key=prefix,
                    rule_id="AUTH_GUARD_MISSING",
                ),
                source_layers=("AUTH_STATIC",),
                owasp_category="OWASP A01:2025 Broken Access Control",
                cwe_id="CWE-306",
                severity="LOW",
                confidence="LOW",
                title=f"Missing Auth Middleware on {len(group)} routes under {prefix}",
                location=f"{prefix}/* ({file_hint})",
                evidence_excerpt=redact_text(
                    f"Grouped static routes without auth middleware: "
                    f"{', '.join(sample_routes)}{extra}",
                    max_chars=490,
                ),
                remediation=first.remediation,
                rule_id="AUTH_GUARD_MISSING",
                category="MISSING_AUTH_GUARD",
                file_path=first.file_path,
                line=first.line,
                route_group_prefix=prefix,
                is_deploy_blocker=False,
            )
        )

    return sort_unified_findings(kept)


def finalize_unified_findings(
    findings: Iterable[UnifiedFinding],
) -> tuple[UnifiedFinding, ...]:
    """Run cross-layer deduplication, AuthGuard grouping, and severity sorting."""
    deduped = deduplicate_unified_findings(findings)
    return group_static_auth_guard_findings(deduped)


__all__ = [
    "CONFIDENCE_RANK",
    "SEVERITY_RANK",
    "ConfidenceRank",
    "SeverityLevel",
    "UnifiedFinding",
    "compute_finding_id",
    "deduplicate_unified_findings",
    "finalize_unified_findings",
    "group_static_auth_guard_findings",
    "is_sensitive_auth_path",
    "map_auth_guard_to_unified",
    "map_config_to_unified",
    "map_confirmed_to_unified",
    "map_misconfig_to_unified",
    "map_potential_to_unified",
    "map_secret_to_unified",
    "normalize_category",
    "normalize_confidence",
    "normalize_endpoint_parts",
    "normalize_severity",
    "redact_endpoint",
    "redact_inline_text",
    "sort_unified_findings",
]
