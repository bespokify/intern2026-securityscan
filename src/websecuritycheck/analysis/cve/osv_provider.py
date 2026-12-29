"""Cached and opt-in live OSV vulnerability knowledge providers with A05 CWE filtering."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from websecuritycheck.domain.enums import TechnologyCategory

from ..repo_fs import safe_json_loads
from .models import (
    CPEProductEntry,
    CVEAdvisoryRecord,
    CVEProviderError,
    InjectionScopeStatus,
    ProductMatchKind,
    VersionScheme,
)
from .policy import InjectionScopePolicy
from .provider import LocalSeedCVEProvider, VulnerabilityKnowledgeProvider

_CVE_ID_RE = re.compile(r"^CVE-(1999|20[0-9]{2})-[0-9]{4,}$")
_CWE_ID_RE = re.compile(r"^CWE-[1-9][0-9]*$")
_NUMERIC_VERSION_RE = re.compile(r"^[vV]?(\d+\.\d+(?:\.\d+)?)$")
_DEFAULT_OSV_API_URL = "https://api.osv.dev/v1/query"
_MAX_OSV_RESPONSE_BYTES = 5 * 1024 * 1024
_MAX_OSV_CACHE_BYTES = 16 * 1024 * 1024


def _validate_osv_api_url(api_url: str) -> str:
    if not isinstance(api_url, str) or not api_url.strip():
        raise ValueError("LiveOSVCVEProvider api_url must be a non-empty HTTPS URL")
    cleaned = api_url.strip()
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"LiveOSVCVEProvider api_url must use https scheme: {api_url!r}")
    return cleaned


def _normalize_numeric_version(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if cleaned == "0":
        return "0.0.0"
    m = _NUMERIC_VERSION_RE.fullmatch(cleaned)
    return m.group(1) if m else None


def _extract_cve_id(osv_vuln: Mapping[str, Any]) -> str | None:
    raw_id = osv_vuln.get("id")
    if isinstance(raw_id, str) and _CVE_ID_RE.fullmatch(raw_id.strip()):
        return raw_id.strip()
    aliases = osv_vuln.get("aliases")
    if isinstance(aliases, Sequence) and not isinstance(aliases, (str, bytes)):
        for alias in aliases:
            if isinstance(alias, str) and _CVE_ID_RE.fullmatch(alias.strip()):
                return alias.strip()
    return None


def _extract_cwe_ids(osv_vuln: Mapping[str, Any]) -> tuple[str, ...]:
    db_spec = osv_vuln.get("database_specific")
    if not isinstance(db_spec, Mapping):
        return ()
    raw_cwes = db_spec.get("cwe_ids")
    if not isinstance(raw_cwes, Sequence) or isinstance(raw_cwes, (str, bytes)):
        return ()
    found: list[str] = []
    seen: set[str] = set()
    for item in raw_cwes:
        if not isinstance(item, str):
            continue
        cleaned = item.strip().upper()
        if _CWE_ID_RE.fullmatch(cleaned) and cleaned not in seen:
            seen.add(cleaned)
            found.append(cleaned)
    return tuple(found)


def _extract_affected_range(
    osv_vuln: Mapping[str, Any],
    *,
    ecosystem: str,
    package_name: str,
) -> str | None:
    affected_list = osv_vuln.get("affected")
    if not isinstance(affected_list, Sequence) or isinstance(affected_list, (str, bytes)):
        return None

    eco_cf = ecosystem.casefold().strip()
    pkg_cf = package_name.casefold().strip()
    clauses: list[str] = []

    for entry in affected_list:
        if not isinstance(entry, Mapping):
            continue
        pkg = entry.get("package")
        if isinstance(pkg, Mapping):
            entry_eco = str(pkg.get("ecosystem", "")).casefold().strip()
            entry_name = str(pkg.get("name", "")).casefold().strip()
            if entry_eco and entry_eco != eco_cf:
                continue
            if entry_name and entry_name != pkg_cf:
                continue

        ranges = entry.get("ranges")
        if isinstance(ranges, Sequence) and not isinstance(ranges, (str, bytes)):
            for rng in ranges:
                if not isinstance(rng, Mapping):
                    continue
                rng_type = str(rng.get("type", "")).upper()
                if rng_type not in {"ECOSYSTEM", "SEMVER"}:
                    continue
                events = rng.get("events")
                if not isinstance(events, Sequence) or isinstance(events, (str, bytes)):
                    continue
                current_intro: str | None = None
                for ev in events:
                    if not isinstance(ev, Mapping):
                        continue
                    if "introduced" in ev:
                        if current_intro is not None:
                            clauses.append(f">={current_intro}")
                        current_intro = _normalize_numeric_version(ev.get("introduced"))
                    elif "fixed" in ev:
                        fixed_v = _normalize_numeric_version(ev.get("fixed"))
                        if fixed_v is not None:
                            if current_intro and current_intro != "0.0.0":
                                clauses.append(f">={current_intro}, <{fixed_v}")
                            else:
                                clauses.append(f"<{fixed_v}")
                        current_intro = None
                    elif "last_affected" in ev:
                        last_v = _normalize_numeric_version(ev.get("last_affected"))
                        if last_v is not None:
                            if current_intro and current_intro != "0.0.0":
                                clauses.append(f">={current_intro}, <={last_v}")
                            else:
                                clauses.append(f"<={last_v}")
                        current_intro = None
                if current_intro is not None:
                    clauses.append(f">={current_intro}")

        if not clauses:
            versions = entry.get("versions")
            if isinstance(versions, Sequence) and not isinstance(versions, (str, bytes)):
                for raw_v in versions:
                    norm_v = _normalize_numeric_version(raw_v)
                    if norm_v is not None:
                        clauses.append(f"=={norm_v}")

    if not clauses:
        return None
    # Preserve order while deduplicating
    deduped = list(dict.fromkeys(clauses))
    return "; ".join(deduped)


def _extract_advisory_url(osv_vuln: Mapping[str, Any], osv_id: str) -> str:
    refs = osv_vuln.get("references")
    if isinstance(refs, Sequence) and not isinstance(refs, (str, bytes)):
        for preferred_type in ("ADVISORY", "WEB"):
            for ref in refs:
                if not isinstance(ref, Mapping):
                    continue
                if str(ref.get("type", "")).upper() == preferred_type:
                    url = ref.get("url")
                    if isinstance(url, str) and url.strip():
                        return url.strip()
    return f"https://osv.dev/vulnerability/{osv_id}"


def osv_record_to_advisories(
    osv_vuln: Mapping[str, Any],
    *,
    ecosystem: str,
    package_name: str,
    vendor: str | None = None,
    cpe_prefix: str | None = None,
    provider_name: str = "osv_provider",
    catalog_version: str = "2026.12",
) -> list[CVEAdvisoryRecord]:
    """Convert a single OSV JSON vulnerability record into CVEAdvisoryRecord(s)."""
    cve_id = _extract_cve_id(osv_vuln)
    if cve_id is None:
        return []

    affected_range = _extract_affected_range(
        osv_vuln, ecosystem=ecosystem, package_name=package_name
    )
    if not affected_range:
        return []

    cwe_ids = _extract_cwe_ids(osv_vuln)
    primary_cwe_id = cwe_ids[0] if cwe_ids else None

    osv_id = str(osv_vuln.get("id") or cve_id).strip()
    raw_summary = osv_vuln.get("summary") or osv_vuln.get("details")
    summary = (
        str(raw_summary).strip()
        if isinstance(raw_summary, str) and len(str(raw_summary).strip()) >= 5
        else f"OSV advisory {cve_id} affecting {package_name}"
    )

    raw_published = osv_vuln.get("published")
    published_date = (
        str(raw_published).strip()[:10]
        if isinstance(raw_published, str) and len(str(raw_published).strip()) >= 4
        else "2026-01-01"
    )

    db_spec = osv_vuln.get("database_specific")
    cvss_score: float | None = None
    preconditions: tuple[str, ...] = ()
    if isinstance(db_spec, Mapping):
        raw_score = db_spec.get("cvss_score")
        if isinstance(raw_score, (int, float)) and 0.0 <= float(raw_score) <= 10.0:
            cvss_score = float(raw_score)
        raw_pre = db_spec.get("environmental_preconditions")
        if isinstance(raw_pre, Sequence) and not isinstance(raw_pre, (str, bytes)):
            preconditions = tuple(
                str(x).strip() for x in raw_pre if isinstance(x, str) and x.strip()
            )

    clean_pkg = package_name.strip().lower()
    clean_vendor = (vendor or clean_pkg).strip().lower()
    clean_cpe = (cpe_prefix or f"cpe:2.3:a:{clean_vendor}:{clean_pkg}").strip()

    advisory = CVEAdvisoryRecord(
        cve_id=cve_id,  # type: ignore[arg-type]
        vendor=clean_vendor,
        product=clean_pkg,
        cpe_prefix=clean_cpe,
        version_scheme=VersionScheme.NUMERIC_DOT,
        affected_range=affected_range,
        primary_cwe_id=primary_cwe_id,  # type: ignore[arg-type]
        cwe_ids=cwe_ids,  # type: ignore[arg-type]
        cvss_score=cvss_score,
        environmental_preconditions=preconditions,
        summary=summary,
        advisory_source=f"OSV ({osv_id})",
        published_date=published_date,
        advisory_url=_extract_advisory_url(osv_vuln, osv_id),
        provider_name=provider_name,
        catalog_version=catalog_version,
    )
    return [advisory]


class CachedOSVCVEProvider:
    """Offline deterministic OSV-backed provider strictly filtered to OWASP A05:2025 Injection."""

    is_complete_source: bool = False

    def __init__(
        self,
        cache_path: Path | None = None,
        *,
        fallback_provider: VulnerabilityKnowledgeProvider | None = None,
        scope_policy: InjectionScopePolicy | None = None,
    ) -> None:
        if cache_path is None:
            cache_path = Path(__file__).resolve().parent.parent / "data" / "a05_osv_cache.json"
        self._path = cache_path
        self._fallback = fallback_provider or LocalSeedCVEProvider()
        self._scope_policy = scope_policy or InjectionScopePolicy()
        self._products: list[CPEProductEntry] = []
        self._product_ecosystems: dict[tuple[str, str], tuple[str, str]] = {}
        self._advisories_by_product: dict[tuple[str, str], list[CVEAdvisoryRecord]] = {}
        self._load_cache()

    def _load_cache(self) -> None:
        if not self._path.exists() or not self._path.is_file():
            raise CVEProviderError(f"OSV cache file does not exist: {self._path}")
        try:
            with open(self._path, "rb") as f:
                raw_bytes = f.read(_MAX_OSV_CACHE_BYTES + 1)
            if len(raw_bytes) > _MAX_OSV_CACHE_BYTES:
                raise CVEProviderError(
                    f"OSV cache file exceeds {_MAX_OSV_CACHE_BYTES} bytes: {self._path}"
                )
            raw_data = safe_json_loads(raw_bytes.decode("utf-8"))
        except CVEProviderError:
            raise
        except Exception as exc:
            raise CVEProviderError(
                f"Failed to read OSV cache JSON from {self._path}: {exc}"
            ) from exc

        if raw_data is None:
            raise CVEProviderError(
                f"Failed to parse OSV cache JSON from {self._path}: invalid or deeply nested JSON"
            )

        if not isinstance(raw_data, dict):
            raise CVEProviderError("OSV cache JSON root must be an object")

        catalog_version = str(raw_data.get("catalog_version") or "2026.12")
        provider_name = str(raw_data.get("provider_name") or "cached_osv_a05")

        pkg_index: dict[tuple[str, str], tuple[CPEProductEntry, str, str]] = {}
        try:
            for p_dict in raw_data.get("products", []):
                entry = CPEProductEntry(
                    vendor=p_dict["vendor"],
                    product=p_dict["product"],
                    cpe_prefix=p_dict["cpe_prefix"],
                    version_scheme=p_dict.get("version_scheme", VersionScheme.NUMERIC_DOT),
                    exact_names=tuple(p_dict.get("exact_names", ())),
                    aliases=tuple(p_dict.get("aliases", ())),
                    allowed_categories=tuple(
                        TechnologyCategory(c) for c in p_dict.get("allowed_categories", ())
                    ),
                )
                self._products.append(entry)
                ecosystem = str(p_dict["ecosystem"]).strip()
                vp_key = (entry.vendor.casefold(), entry.product.casefold())
                self._product_ecosystems[vp_key] = (ecosystem, entry.product)
                pkg_index[(ecosystem.casefold(), entry.product.casefold())] = (
                    entry,
                    ecosystem,
                    entry.product,
                )
                for en in entry.exact_names:
                    pkg_index.setdefault(
                        (ecosystem.casefold(), en.casefold()), (entry, ecosystem, en)
                    )

            for raw_vuln in raw_data.get("vulnerabilities", []):
                if not isinstance(raw_vuln, Mapping):
                    continue
                affected_entries = raw_vuln.get("affected", [])
                if not isinstance(affected_entries, Sequence):
                    continue
                matched_keys: set[tuple[str, str]] = set()
                for aff in affected_entries:
                    if not isinstance(aff, Mapping):
                        continue
                    pkg = aff.get("package")
                    if not isinstance(pkg, Mapping):
                        continue
                    eco = str(pkg.get("ecosystem", "")).strip()
                    name = str(pkg.get("name", "")).strip()
                    idx_hit = pkg_index.get((eco.casefold(), name.casefold()))
                    if idx_hit is None:
                        continue
                    prod_entry, canonical_eco, _canonical_name = idx_hit
                    vp_key = (prod_entry.vendor.casefold(), prod_entry.product.casefold())
                    if vp_key in matched_keys:
                        continue
                    matched_keys.add(vp_key)
                    converted = osv_record_to_advisories(
                        raw_vuln,
                        ecosystem=canonical_eco,
                        package_name=name,
                        vendor=prod_entry.vendor,
                        cpe_prefix=prod_entry.cpe_prefix,
                        provider_name=provider_name,
                        catalog_version=catalog_version,
                    )
                    for adv in converted:
                        if self._scope_policy.evaluate(adv).status == InjectionScopeStatus.ALLOWED:
                            self._advisories_by_product.setdefault(vp_key, []).append(adv)
        except CVEProviderError:
            raise
        except Exception as exc:
            raise CVEProviderError(f"Malformed record in OSV cache: {exc}") from exc

    def ecosystem_package_for(self, vendor: str, product: str) -> tuple[str, str] | None:
        """Return (ecosystem, package_name) for a resolved (vendor, product) pair if known."""
        return self._product_ecosystems.get((vendor.casefold().strip(), product.casefold().strip()))

    def resolve_product(
        self, normalized_name: str, category: TechnologyCategory
    ) -> tuple[ProductMatchKind, CPEProductEntry | None]:
        name_clean = normalized_name.casefold().strip()
        exact_matches: list[CPEProductEntry] = []
        alias_matches: list[CPEProductEntry] = []

        for p in self._products:
            cat_ok = category in p.allowed_categories or category == TechnologyCategory.OTHER
            if not cat_ok:
                continue

            is_exact = (
                name_clean == f"{p.vendor}:{p.product}".casefold()
                or name_clean == p.product.casefold()
                or any(name_clean == en.casefold() for en in p.exact_names)
            )
            if is_exact:
                exact_matches.append(p)
                continue

            if any(name_clean == al.casefold() for al in p.aliases):
                alias_matches.append(p)

        if len(exact_matches) == 1:
            return ProductMatchKind.EXACT, exact_matches[0]
        if len(exact_matches) > 1:
            return ProductMatchKind.AMBIGUOUS, None

        if len(alias_matches) == 1:
            return ProductMatchKind.ALIAS, alias_matches[0]
        if len(alias_matches) > 1:
            return ProductMatchKind.AMBIGUOUS, None

        return self._fallback.resolve_product(normalized_name, category)

    def query_by_product(self, vendor: str, product: str) -> Sequence[CVEAdvisoryRecord]:
        key = (vendor.casefold().strip(), product.casefold().strip())
        seen_cves: set[str] = set()
        results: list[CVEAdvisoryRecord] = []

        for adv in self._advisories_by_product.get(key, ()):
            if adv.cve_id in seen_cves:
                continue
            if self._scope_policy.evaluate(adv).status == InjectionScopeStatus.ALLOWED:
                seen_cves.add(adv.cve_id)
                results.append(adv)

        for adv in self._fallback.query_by_product(vendor, product):
            if adv.cve_id in seen_cves:
                continue
            if self._scope_policy.evaluate(adv).status == InjectionScopeStatus.ALLOWED:
                seen_cves.add(adv.cve_id)
                results.append(adv)

        return tuple(results)

    async def aresolve_product(
        self, normalized_name: str, category: TechnologyCategory
    ) -> tuple[ProductMatchKind, CPEProductEntry | None]:
        return self.resolve_product(normalized_name, category)

    async def aquery_by_product(self, vendor: str, product: str) -> Sequence[CVEAdvisoryRecord]:
        return self.query_by_product(vendor, product)


class LiveOSVCVEProvider:
    """Opt-in live OSV API provider with strict A05 filtering and automatic cached fallback."""

    is_complete_source: bool = False

    def __init__(
        self,
        *,
        enable_live_osv: bool = False,
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
        fallback_provider: CachedOSVCVEProvider | None = None,
        scope_policy: InjectionScopePolicy | None = None,
        api_url: str = _DEFAULT_OSV_API_URL,
    ) -> None:
        self._enable_live_osv = enable_live_osv
        self._timeout_seconds = timeout_seconds
        self._transport = transport
        self._scope_policy = scope_policy or InjectionScopePolicy()
        self._fallback = fallback_provider or CachedOSVCVEProvider(scope_policy=self._scope_policy)
        self._api_url = _validate_osv_api_url(api_url)
        self._warnings: list[str] = []

    @property
    def warnings(self) -> tuple[str, ...]:
        """Diagnostic warnings collected when live OSV queries fall back to cache."""
        return tuple(self._warnings)

    def ecosystem_package_for(self, vendor: str, product: str) -> tuple[str, str] | None:
        """Return (ecosystem, package_name) for a resolved (vendor, product) pair if known."""
        return self._fallback.ecosystem_package_for(vendor, product)

    def resolve_product(
        self, normalized_name: str, category: TechnologyCategory
    ) -> tuple[ProductMatchKind, CPEProductEntry | None]:
        return self._fallback.resolve_product(normalized_name, category)

    async def aresolve_product(
        self, normalized_name: str, category: TechnologyCategory
    ) -> tuple[ProductMatchKind, CPEProductEntry | None]:
        return self.resolve_product(normalized_name, category)

    async def aquery_by_product(self, vendor: str, product: str) -> Sequence[CVEAdvisoryRecord]:
        if not self._enable_live_osv:
            return await self._fallback.aquery_by_product(vendor, product)

        eco_pkg = self._fallback.ecosystem_package_for(vendor, product)
        if eco_pkg is None:
            return await self._fallback.aquery_by_product(vendor, product)

        ecosystem, package_name = eco_pkg
        payload = {"package": {"name": package_name, "ecosystem": ecosystem}}

        try:
            async with (
                httpx.AsyncClient(
                    timeout=self._timeout_seconds,
                    transport=self._transport,
                    follow_redirects=False,
                ) as client,
                client.stream("POST", self._api_url, json=payload) as response,
            ):
                if response.status_code != 200:
                    self._warnings.append(
                        f"Live OSV query for {ecosystem}/{package_name} returned HTTP "
                        f"{response.status_code}; fell back to CachedOSVCVEProvider."
                    )
                    return await self._fallback.aquery_by_product(vendor, product)
                content_length = response.headers.get("content-length")
                if (
                    content_length
                    and content_length.isdigit()
                    and int(content_length) > _MAX_OSV_RESPONSE_BYTES
                ):
                    raise ValueError(
                        f"Live OSV response exceeded {_MAX_OSV_RESPONSE_BYTES} bytes"
                    )
                chunks: list[bytes] = []
                total_bytes = 0
                async for chunk in response.aiter_bytes():
                    total_bytes += len(chunk)
                    if total_bytes > _MAX_OSV_RESPONSE_BYTES:
                        raise ValueError(
                            f"Live OSV response exceeded {_MAX_OSV_RESPONSE_BYTES} bytes"
                        )
                    chunks.append(chunk)
            raw_text = b"".join(chunks).decode("utf-8", errors="replace")
            data = safe_json_loads(raw_text)
            if data is None:
                raise ValueError("Live OSV response was invalid or deeply nested JSON")
        except Exception as exc:
            self._warnings.append(
                f"Live OSV query for {ecosystem}/{package_name} failed ({exc}); "
                "fell back to CachedOSVCVEProvider."
            )
            return await self._fallback.aquery_by_product(vendor, product)

        if not isinstance(data, Mapping):
            self._warnings.append(
                f"Live OSV response for {ecosystem}/{package_name} was not a JSON object; "
                "fell back to CachedOSVCVEProvider."
            )
            return await self._fallback.aquery_by_product(vendor, product)

        vulns = data.get("vulns")
        if not isinstance(vulns, Sequence) or isinstance(vulns, (str, bytes)):
            return ()

        seen_cves: set[str] = set()
        allowed: list[CVEAdvisoryRecord] = []
        for raw_vuln in vulns:
            if not isinstance(raw_vuln, Mapping):
                continue
            converted = osv_record_to_advisories(
                raw_vuln,
                ecosystem=ecosystem,
                package_name=package_name,
                vendor=vendor,
                provider_name="live_osv_api",
            )
            for adv in converted:
                if adv.cve_id in seen_cves:
                    continue
                if self._scope_policy.evaluate(adv).status == InjectionScopeStatus.ALLOWED:
                    seen_cves.add(adv.cve_id)
                    allowed.append(adv)
        return tuple(allowed)

    def query_by_product(self, vendor: str, product: str) -> Sequence[CVEAdvisoryRecord]:
        if not self._enable_live_osv:
            return self._fallback.query_by_product(vendor, product)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.aquery_by_product(vendor, product))
        self._warnings.append(
            "Synchronous query_by_product called on LiveOSVCVEProvider inside an active event "
            "loop; use aquery_by_product / aextract_cve_candidates. Fell back to cache."
        )
        return self._fallback.query_by_product(vendor, product)


__all__ = [
    "CachedOSVCVEProvider",
    "LiveOSVCVEProvider",
    "osv_record_to_advisories",
]
