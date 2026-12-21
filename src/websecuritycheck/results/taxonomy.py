"""Canonical security finding taxonomy (OWASP, CWE, default severity, remediation)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

_OWASP_A01 = "OWASP A01:2025 Broken Access Control"
_OWASP_A02 = "OWASP A02:2025 Security Misconfiguration"
_OWASP_A02_SECRETS = "OWASP A02:2025 Security Misconfiguration / Secrets"
_OWASP_A03 = "OWASP A03:2025 Software Supply Chain Failures"
_OWASP_A05 = "OWASP A05:2025 Injection"


@dataclass(frozen=True, slots=True)
class TaxonomyEntry:
    """Canonical metadata entry for a normalized finding category."""

    cwe_id: str
    owasp_category: str
    default_severity: str
    remediation: str


CATEGORY_ALIASES: Mapping[str, str] = MappingProxyType(
    {
        "SQLI": "SQL_INJECTION",
        "REFLECTED_XSS": "XSS",
        "DOM_XSS": "XSS",
        "COMMAND_INJECTION": "OS_COMMAND_INJECTION",
        "CMDI": "OS_COMMAND_INJECTION",
        "NOSQLI": "NOSQL_INJECTION",
    }
)

DEFAULT_TAXONOMY_ENTRY = TaxonomyEntry(
    cwe_id="CWE-74",
    owasp_category=_OWASP_A05,
    default_severity="MEDIUM",
    remediation="Validate, sanitize, and parameterize all untrusted inputs before reaching sinks.",
)


def normalize_category(category: str | None) -> str:
    """Normalize raw category labels and aliases into canonical uppercase identifiers."""
    raw = (category or "UNKNOWN").strip().upper().replace("-", "_").replace(" ", "_")
    return CATEGORY_ALIASES.get(raw, raw)


_RAW_TAXONOMY: dict[str, TaxonomyEntry] = {
    # OWASP A05:2025 Injection (and VulnerabilityCategory enum coverage)
    "SQL_INJECTION": TaxonomyEntry(
        cwe_id="CWE-89",
        owasp_category=_OWASP_A05,
        default_severity="HIGH",
        remediation=(
            "Use parameterized queries / prepared statements instead of string concatenation."
        ),
    ),
    "XSS": TaxonomyEntry(
        cwe_id="CWE-79",
        owasp_category=_OWASP_A05,
        default_severity="MEDIUM",
        remediation=(
            "Apply context-aware output encoding and avoid injecting untrusted input into "
            "HTML/DOM."
        ),
    ),
    "OS_COMMAND_INJECTION": TaxonomyEntry(
        cwe_id="CWE-78",
        owasp_category=_OWASP_A05,
        default_severity="CRITICAL",
        remediation=(
            "Avoid invoking a shell with user input; use argv arrays "
            "(e.g. subprocess.run([...], shell=False))."
        ),
    ),
    "CODE_INJECTION": TaxonomyEntry(
        cwe_id="CWE-94",
        owasp_category=_OWASP_A05,
        default_severity="CRITICAL",
        remediation=(
            "Never pass untrusted input to eval/exec/Function; use safe parsers or allowlists."
        ),
    ),
    "CRLF_INJECTION": TaxonomyEntry(
        cwe_id="CWE-93",
        owasp_category=_OWASP_A05,
        default_severity="MEDIUM",
        remediation=(
            "Strip CR (\\r) and LF (\\n) characters before setting HTTP response headers."
        ),
    ),
    "SSTI": TaxonomyEntry(
        cwe_id="CWE-1336",
        owasp_category=_OWASP_A05,
        default_severity="HIGH",
        remediation=(
            "Pass user input as template context variables rather than rendering it as a template."
        ),
    ),
    "NOSQL_INJECTION": TaxonomyEntry(
        cwe_id="CWE-943",
        owasp_category=_OWASP_A05,
        default_severity="HIGH",
        remediation=(
            "Validate and cast input types (e.g. str) and reject MongoDB operator keys ($ne, $gt)."
        ),
    ),
    "LDAP_XPATH_ORM_INJECTION": TaxonomyEntry(
        cwe_id="CWE-90",
        owasp_category=_OWASP_A05,
        default_severity="HIGH",
        remediation=(
            "Use parameterized LDAP/XPath/ORM queries and escape special filter characters."
        ),
    ),
    "PATH_TRAVERSAL": TaxonomyEntry(
        cwe_id="CWE-22",
        owasp_category=_OWASP_A01,
        default_severity="HIGH",
        remediation=(
            "Canonicalize file paths and enforce containment within an allowlisted base directory."
        ),
    ),
    "KNOWN_CVE": TaxonomyEntry(
        cwe_id="CWE-1395",
        owasp_category=_OWASP_A03,
        default_severity="HIGH",
        remediation=(
            "Upgrade the affected dependency to a patched version and re-run vulnerability checks."
        ),
    ),
    # OWASP A01:2025 Broken Access Control
    "BROKEN_ACCESS_CONTROL": TaxonomyEntry(
        cwe_id="CWE-306",
        owasp_category=_OWASP_A01,
        default_severity="HIGH",
        remediation=(
            "Enforce authentication middleware/dependencies on this endpoint and deny "
            "unauthenticated or invalid-token requests with HTTP 401/403."
        ),
    ),
    "MISSING_AUTH_GUARD": TaxonomyEntry(
        cwe_id="CWE-306",
        owasp_category=_OWASP_A01,
        default_severity="MEDIUM",
        remediation=(
            "Attach the route group's authentication/authorization middleware or explicitly "
            "mark the route as intentionally public."
        ),
    ),
    # Secrets & passive web config
    "SECRETS": TaxonomyEntry(
        cwe_id="CWE-798",
        owasp_category=_OWASP_A02_SECRETS,
        default_severity="HIGH",
        remediation=(
            "Remove the hardcoded credential from source control, load it from environment "
            "variables or a secret manager, and rotate the exposed key immediately."
        ),
    ),
    "WEB_CONFIG": TaxonomyEntry(
        cwe_id="CWE-16",
        owasp_category=_OWASP_A02,
        default_severity="LOW",
        remediation="Configure recommended HTTP security headers and TLS/cookie hardening.",
    ),
    # OWASP A02:2025 Security Misconfiguration
    "DEBUG_MODE_ENABLED": TaxonomyEntry(
        cwe_id="CWE-489",
        owasp_category=_OWASP_A02,
        default_severity="HIGH",
        remediation="Disable debug mode in production and default DEBUG env flags to False.",
    ),
    "JWT_WEAK_CONFIG": TaxonomyEntry(
        cwe_id="CWE-347",
        owasp_category=_OWASP_A02,
        default_severity="HIGH",
        remediation=(
            "Enforce signature verification with an explicit strong algorithm (HS256/RS256) "
            "and an env-loaded secret."
        ),
    ),
    "JWT_HARDCODED_SECRET": TaxonomyEntry(
        cwe_id="CWE-347",
        owasp_category=_OWASP_A02,
        default_severity="HIGH",
        remediation="Move JWT signing secrets to environment variables / secret manager.",
    ),
    "STACKTRACE_EXPOSED": TaxonomyEntry(
        cwe_id="CWE-209",
        owasp_category=_OWASP_A02,
        default_severity="MEDIUM",
        remediation=(
            "Return generic error responses to clients and log stack traces server-side only."
        ),
    ),
    "EXPRESS_STACKTRACE_LEAK": TaxonomyEntry(
        cwe_id="CWE-209",
        owasp_category=_OWASP_A02,
        default_severity="MEDIUM",
        remediation=(
            "Return generic error responses to clients and log stack traces server-side only."
        ),
    ),
    "VERBOSE_ERROR": TaxonomyEntry(
        cwe_id="CWE-209",
        owasp_category=_OWASP_A02,
        default_severity="MEDIUM",
        remediation=(
            "Harden the application/server configuration according to OWASP security defaults."
        ),
    ),
    "INSECURE_SESSION_COOKIE": TaxonomyEntry(
        cwe_id="CWE-614",
        owasp_category=_OWASP_A02,
        default_severity="MEDIUM",
        remediation="Set HttpOnly=True, Secure=True, and SameSite=Lax/Strict on session cookies.",
    ),
    "CORS_WILDCARD_CREDENTIALS": TaxonomyEntry(
        cwe_id="CWE-942",
        owasp_category=_OWASP_A02,
        default_severity="HIGH",
        remediation=(
            "Restrict Access-Control-Allow-Origin to an explicit allowlist when credentials are on."
        ),
    ),
    "CORS_CREDENTIAL_REFLECTION": TaxonomyEntry(
        cwe_id="CWE-942",
        owasp_category=_OWASP_A02,
        default_severity="HIGH",
        remediation=(
            "Restrict Access-Control-Allow-Origin to an explicit allowlist when credentials are on."
        ),
    ),
    "CORS_MISCONFIGURATION": TaxonomyEntry(
        cwe_id="CWE-942",
        owasp_category=_OWASP_A02,
        default_severity="MEDIUM",
        remediation=(
            "Harden the application/server configuration according to OWASP security defaults."
        ),
    ),
    "EXPOSED_ENV_FILE": TaxonomyEntry(
        cwe_id="CWE-538",
        owasp_category=_OWASP_A02,
        default_severity="CRITICAL",
        remediation=(
            "Block access to dotfiles (/.env*) in web server config and rotate exposed credentials."
        ),
    ),
    "EXPOSED_GIT_DIR": TaxonomyEntry(
        cwe_id="CWE-538",
        owasp_category=_OWASP_A02,
        default_severity="HIGH",
        remediation="Deny HTTP access to /.git/ in reverse proxy / web server configuration.",
    ),
    "EXPOSED_GIT_HEAD": TaxonomyEntry(
        cwe_id="CWE-538",
        owasp_category=_OWASP_A02,
        default_severity="HIGH",
        remediation="Deny HTTP access to /.git/ in reverse proxy / web server configuration.",
    ),
    "EXPOSED_API_DOCS": TaxonomyEntry(
        cwe_id="CWE-538",
        owasp_category=_OWASP_A02,
        default_severity="MEDIUM",
        remediation="Disable or protect Swagger/OpenAPI documentation endpoints in production.",
    ),
    "GRAPHQL_INTROSPECTION_ENABLED": TaxonomyEntry(
        cwe_id="CWE-538",
        owasp_category=_OWASP_A02,
        default_severity="MEDIUM",
        remediation="Disable GraphQL introspection in production environments.",
    ),
}

CATEGORY_TAXONOMY: Mapping[str, TaxonomyEntry] = MappingProxyType(_RAW_TAXONOMY)


def lookup_category_taxonomy(category: str) -> TaxonomyEntry:
    """Resolve a finding category (or alias) to its canonical `TaxonomyEntry`."""
    return CATEGORY_TAXONOMY.get(normalize_category(category), DEFAULT_TAXONOMY_ENTRY)


__all__ = [
    "CATEGORY_ALIASES",
    "CATEGORY_TAXONOMY",
    "DEFAULT_TAXONOMY_ENTRY",
    "TaxonomyEntry",
    "lookup_category_taxonomy",
    "normalize_category",
]
