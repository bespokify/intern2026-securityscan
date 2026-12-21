"""Module 3 CVE_SAFE_CHECK adapter wrapping offline-allowlisted Layer 6 Nuclei."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from mcp_servers.websec_tools.errors import ToolError
from mcp_servers.websec_tools.validation import nuclei as l6_nuclei
from websecuritycheck.domain.models import ExecutionPolicy

from ._policy import (
    check_scope_and_policy,
    effective_timeout_seconds,
    execution_status_for_tool_error,
    record_artifact_manifests,
)
from .models import (
    CapabilityExecutionStatus,
    CveSafeCheckCapabilityInput,
    CveSafeCheckCapabilityOutput,
    DetectionStatus,
    HttpRequestCapabilityOutput,
    RiskProfile,
    TemplateProof,
)
from .resolvers import (
    InMemoryRequestMaterializer,
    RequestMaterializerProtocol,
    resolve_template_allowlist_from_materializer,
)
from .verifier import verify_cve_safe_check_proofs

L6CheckCveFn = Callable[..., Awaitable[dict[str, Any]]]


_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


def _verify_allowlist_sha256(template_paths: Sequence[Path], allowlist_root: Path | None) -> bool:
    """Fail-closed normalized-LF SHA-256 verification against allowlist.json."""
    if allowlist_root is None:
        return False
    try:
        root_resolved = allowlist_root.resolve()
    except OSError:
        return False
    index_file = root_resolved / "allowlist.json"
    if not index_file.is_file():
        return False
    try:
        payload = json.loads(index_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    entries = payload.get("templates") if isinstance(payload, dict) else None
    if not isinstance(entries, dict):
        return False
    expected_by_path: dict[Path, str] = {}
    for meta in entries.values():
        if not isinstance(meta, dict) or not isinstance(meta.get("file"), str):
            continue
        sha = meta.get("sha256")
        if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha.strip().lower()):
            continue
        try:
            resolved_entry = (root_resolved / meta["file"]).resolve()
            if not resolved_entry.is_relative_to(root_resolved):
                continue
        except OSError:
            continue
        expected_by_path[resolved_entry] = sha.strip().lower()
    for path in template_paths:
        try:
            resolved_tpl = path.resolve(strict=True)
        except OSError:
            return False
        expected = expected_by_path.get(resolved_tpl)
        if expected is None:
            return False
        try:
            actual = hashlib.sha256(resolved_tpl.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
        except OSError:
            return False
        if actual != expected:
            return False
    return True


class NucleiCveAdapter:
    """SDK adapter executing ``CVE_SAFE_CHECK`` via Layer 6 ``nuclei.check_cve_nuclei``."""

    def __init__(
        self,
        *,
        authorized_scope: Sequence[str] | None = None,
        policy: ExecutionPolicy | None = None,
        materializer: RequestMaterializerProtocol | None = None,
        check_fn: L6CheckCveFn | None = None,
    ) -> None:
        self._scope = list(authorized_scope) if authorized_scope is not None else None
        self._policy = policy
        self._materializer = materializer or InMemoryRequestMaterializer()
        self._check_fn = check_fn or l6_nuclei.check_cve_nuclei

    @property
    def materializer(self) -> RequestMaterializerProtocol:
        return self._materializer

    @staticmethod
    def resolve_refs_for_cve(cve_id: str, *, allowlist_root: Path | None = None) -> list[str]:
        """Return opaque allowlist refs matching the given CVE ID."""
        root = allowlist_root or (
            Path(__file__).resolve().parents[3] / "config" / "nuclei_templates"
        )
        index_file = root / "allowlist.json"
        if not index_file.is_file():
            return []
        try:
            payload = json.loads(index_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        entries = payload.get("templates") if isinstance(payload, dict) else None
        if not isinstance(entries, dict):
            return []
        needle = cve_id.strip().upper()
        return sorted(
            str(ref)
            for ref, meta in entries.items()
            if isinstance(meta, dict)
            and any(str(c).strip().upper() == needle for c in (meta.get("cve_ids") or ()))
        )

    def _check_preconditions(self, request: CveSafeCheckCapabilityInput) -> str | None:
        policy_err = check_scope_and_policy(
            request.target_url,
            authorized_scope=self._scope,
            policy=self._policy,
            tool_ids=("nuclei", "check_cve_nuclei"),
        )
        if policy_err is not None:
            return policy_err
        if request.risk_profile != RiskProfile.LOW:
            return "E_INVALID_ARGUMENT"
        if not request.template_allowlist_refs:
            return "E_UNSUPPORTED_INPUT"
        return None

    async def execute(
        self,
        request: CveSafeCheckCapabilityInput,
        *,
        baseline: HttpRequestCapabilityOutput | None = None,
    ) -> CveSafeCheckCapabilityOutput:
        """Execute offline-allowlisted Nuclei templates and verify template proofs."""

        pre_err = self._check_preconditions(request)
        if pre_err is not None:
            return CveSafeCheckCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code=pre_err,
            )

        template_paths, allowlist_root = resolve_template_allowlist_from_materializer(
            self._materializer, request.template_allowlist_refs
        )
        if not template_paths:
            return CveSafeCheckCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code="E_UNSUPPORTED_INPUT",
            )
        if not _verify_allowlist_sha256(template_paths, allowlist_root):
            return CveSafeCheckCapabilityOutput(
                execution_status=CapabilityExecutionStatus.FAILED,
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code="E_POLICY_BLOCKED",
            )

        materialized = self._materializer.resolve_request(auth_ref=request.auth_ref)
        effective_timeout = effective_timeout_seconds(request.timeout_seconds, self._policy)

        try:
            envelope_res = await self._check_fn(
                request.target_url,
                template_paths,
                cve_id=request.cve_id,
                technology_name=request.technology_name,
                technology_version=request.technology_version,
                timeout_seconds=effective_timeout,
                max_requests=request.max_requests,
                risk_profile=request.risk_profile.value,
                headers=materialized.headers or None,
                cookies=materialized.cookies or None,
                allowlist_root=allowlist_root,
            )
        except ToolError as exc:
            return CveSafeCheckCapabilityOutput(
                execution_status=execution_status_for_tool_error(exc),
                detection_status=DetectionStatus.INCONCLUSIVE,
                error_code=exc.code,
            )

        data = envelope_res.get("data") or {}
        artifact_refs = record_artifact_manifests(
            self._materializer, data.get("artifact_manifests")
        )

        anomalies_present = (
            not bool(data.get("target_stable", True))
            or bool(data.get("auth_failure_detected", False))
            or bool(data.get("rate_limited", False))
            or bool(data.get("waf_or_filter_detected", False))
        )
        error_code: str | None = None
        if data.get("auth_failure_detected"):
            error_code = "E_AUTH_EXPIRED"
        elif data.get("rate_limited"):
            error_code = "E_RATE_LIMITED"
        elif data.get("waf_or_filter_detected"):
            error_code = "E_WAF_BLOCKED"
        elif data.get("target_stable") is False:
            error_code = "E_TARGET_UNSTABLE"

        executed_ids = {
            str(item).strip()
            for item in (data.get("executed_template_ids") or [])
            if str(item).strip()
        }
        matched_ids = [
            str(item).strip()
            for item in (data.get("matched_template_ids") or [])
            if str(item).strip()
        ]
        matcher_names = [
            str(item).strip() for item in (data.get("matcher_names") or []) if str(item).strip()
        ]

        candidate_proofs: list[TemplateProof] = []
        for finding in data.get("findings") or []:
            tpl_id = str(finding.get("template_id") or "").strip()
            if not tpl_id:
                continue
            finding_cves = finding.get("cve_ids") or []
            resolved_cve = request.cve_id or (str(finding_cves[0]) if finding_cves else None)
            candidate_proofs.append(
                TemplateProof(
                    template_id=tpl_id,
                    verification_method="nuclei_allowlisted_template_match",
                    cve_id=resolved_cve,
                    matcher_name=finding.get("matcher_name"),
                    matched_at=finding.get("matched_at"),
                    evidence_refs=list(artifact_refs),
                    redacted_evidence_summary=finding.get("redacted_evidence_summary"),
                    verified=False,
                )
            )

        raw_output = CveSafeCheckCapabilityOutput(
            execution_status=CapabilityExecutionStatus.COMPLETED,
            detection_status=DetectionStatus.NOT_DETECTED,
            matched_template_ids=matched_ids,
            matcher_names=matcher_names,
            proofs=candidate_proofs,
            artifact_refs=artifact_refs,
            error_code=error_code,
        )
        return verify_cve_safe_check_proofs(
            raw_output,
            allowed_template_ids=executed_ids,
            baseline=baseline,
            candidate_proofs=candidate_proofs,
            anomalies_present=anomalies_present,
        )
