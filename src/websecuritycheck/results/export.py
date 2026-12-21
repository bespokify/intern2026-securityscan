"""Report export - JSON and SARIF.

Two readers, two formats.

**JSON** is the result verbatim: every field of `CheckResult`, nothing
reshaped. Written for a human reading the file and for a script that wants
the SDK's own vocabulary.

**SARIF 2.1.0** is for CI. GitHub code scanning, Azure DevOps and most
quality gates read it, which is how a check becomes a pull-request comment
instead of a log line nobody opens.

Two things about the SARIF mapping are worth knowing before reading it.

*SARIF is file-oriented and we are not.* Its locations want a path and a line
number; ours are a URL and a header name. The target URL goes in
`artifactLocation.uri` and the header or cookie name becomes a
`logicalLocation`. Nothing is invented to fill the line-number slots.

*The trace is the point of `invocations`.* A CI gate that reads only
`results` cannot tell "we checked and found nothing" from "every probe timed
out", and would wave the second one through. So `executionSuccessful`
follows the run status, every `ErrorInfo` becomes a
`toolExecutionNotification`, and the trace rides along in the invocation's
property bag. A failed run is visible without opening a single result.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import secrets
import stat
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import __version__
from .models import CheckResult, ErrorInfo, Finding, TraceStep
from .unified import _safe_redact_url, redact_inline_text

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

TOOL_NAME = "WebSecurityCheck"
TOOL_URI = "https://github.com/David12405/WebSecuritySDK"

#: Every finding is reported at this SARIF level, because findings carry no
#: severity - see `results/models`. `warning` is SARIF's own default for a
#: result whose rule says nothing, so this states what would happen anyway.
#:
#: The cost is real and belongs written down: GitHub code scanning ranks
#: alerts by the `security-severity` property, and without it every alert
#: sorts together. A reader gets the full list and does the triage, which is
#: the honest trade for not having guessed the numbers.
SARIF_LEVEL = "warning"

#: Namespaced so GitHub can tell our fingerprints from another tool's, and
#: versioned so changing how `stable_id` is derived does not silently merge
#: two different alert histories.
FINGERPRINT_KEY = "websecuritycheck/finding/v1"


# --------------------------------------------------------------------------
# JSON
# --------------------------------------------------------------------------


def _is_symlink_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        return bool(callable(is_junction) and is_junction())
    except OSError:
        return True


def _assert_safe_directory(directory: Path) -> None:
    current = directory
    while True:
        if _is_symlink_or_junction(current):
            raise ValueError(f"Refusing to write inside symlink/junction directory: {current}")
        if current.parent == current:
            break
        current = current.parent


def _assert_not_symlink(destination: Path) -> None:
    if _is_symlink_or_junction(destination):
        raise ValueError(f"Refusing to overwrite symlink: {destination}")
    try:
        st = os.lstat(destination)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing to overwrite symlink: {destination}")
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse_flag and (getattr(st, "st_file_attributes", 0) & reparse_flag):
        raise ValueError(f"Refusing to overwrite reparse point/symlink: {destination}")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow:
        fd_check = -1
        try:
            fd_check = os.open(
                destination,
                os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0),
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing to overwrite symlink: {destination}") from exc
            raise
        finally:
            if fd_check >= 0:
                os.close(fd_check)


def safe_write_text(destination: Path, content: str, *, encoding: str = "utf-8") -> Path:
    """Atomically write UTF-8 text while refusing to overwrite symlinks."""
    _assert_not_symlink(destination)
    parent = destination.parent
    _assert_safe_directory(parent)
    parent.mkdir(parents=True, exist_ok=True)
    _assert_safe_directory(parent)
    tmp_path = parent / f".{destination.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(tmp_path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content.encode(encoding))
            handle.flush()
            with contextlib.suppress(OSError):
                os.fsync(handle.fileno())
        _assert_not_symlink(destination)
        os.replace(tmp_path, destination)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return destination


def _redact_check_result(result: CheckResult) -> CheckResult:
    safe_target = _safe_redact_url(result.target)
    safe_findings = [
        f.model_copy(
            update={
                "title": redact_inline_text(f.title, max_chars=max(len(f.title) + 256, 2000)),
                "location": redact_inline_text(
                    f.location, max_chars=max(len(f.location) + 256, 2000)
                ),
                "evidence": redact_inline_text(
                    f.evidence, max_chars=max(len(f.evidence) + 256, 2000)
                ),
            }
        )
        for f in result.findings
    ]
    safe_errors = [
        e.model_copy(
            update={
                "message": redact_inline_text(e.message, max_chars=max(len(e.message) + 256, 2000))
            }
        )
        for e in result.errors
    ]
    safe_notes = (
        redact_inline_text(result.notes, max_chars=max(len(result.notes) + 256, 2000))
        if result.notes
        else result.notes
    )
    safe_trace = [
        step.model_copy(
            update={
                "summary": redact_inline_text(
                    step.summary, max_chars=max(len(step.summary) + 256, 2000)
                ),
                "detail": (
                    redact_inline_text(step.detail, max_chars=max(len(step.detail) + 256, 2000))
                    if step.detail is not None
                    else None
                ),
            }
        )
        for step in result.trace
    ]
    return result.model_copy(
        update={
            "target": safe_target,
            "findings": safe_findings,
            "errors": safe_errors,
            "trace": safe_trace,
            "notes": safe_notes,
        }
    )


def to_json(result: CheckResult | Sequence[CheckResult], *, indent: int | None = 2) -> str:
    """The result as JSON, in the SDK's own vocabulary, with secrets redacted.

    A sequence is written as a JSON array, so `check_all()` output is one
    file rather than four.
    """
    if isinstance(result, CheckResult):
        payload: Any = _redact_check_result(result).model_dump(mode="json")
        return json.dumps(payload, indent=indent, ensure_ascii=False)
    payload = [_redact_check_result(r).model_dump(mode="json") for r in result]
    return json.dumps(payload, indent=indent, ensure_ascii=False)


def write_json(
    result: CheckResult | Sequence[CheckResult],
    path: str | Path,
    *,
    indent: int | None = 2,
) -> Path:
    destination = Path(path)
    return safe_write_text(destination, to_json(result, indent=indent), encoding="utf-8")


# --------------------------------------------------------------------------
# SARIF
# --------------------------------------------------------------------------


def to_sarif(result: CheckResult | Sequence[CheckResult]) -> dict[str, Any]:
    """A SARIF 2.1.0 log.

    One SARIF `run` per `CheckResult`: each check has its own invocation, its
    own trace and its own success, and flattening four checks into one run
    would lose which of them failed.
    """
    results = [result] if isinstance(result, CheckResult) else list(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [_run(_redact_check_result(r)) for r in results],
    }


def write_sarif(result: CheckResult | Sequence[CheckResult], path: str | Path) -> Path:
    destination = Path(path)
    return safe_write_text(
        destination,
        json.dumps(to_sarif(result), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def _run(result: CheckResult) -> dict[str, Any]:
    return {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": __version__,
                "informationUri": TOOL_URI,
                "rules": _rules(result.findings, result.check),
                "notifications": _notification_descriptors(result.errors),
            }
        },
        "automationDetails": {
            "id": f"{TOOL_NAME}/{result.check}/{result.run_id or 'unversioned'}",
            "description": {"text": f"{result.check} check of {result.target}"},
        },
        "invocations": [_invocation(result)],
        "results": [_result(f, result.target) for f in result.findings],
        "properties": {
            "check": result.check,
            "target": result.target,
            "status": result.status,
        },
    }


def _rules(findings: Sequence[Finding], check: str) -> list[dict[str, Any]]:
    """One `reportingDescriptor` per distinct finding id.

    Today a finding *is* its own rule: the checks have no rule catalog yet,
    so there is nothing more stable to key on than `Finding.id`. When the
    catalog lands this becomes one descriptor per rule, written once, and a
    run with three CSP findings stops declaring three rules.
    """
    seen: dict[str, dict[str, Any]] = {}
    for finding in findings:
        if finding.id in seen:
            continue
        seen[finding.id] = {
            "id": finding.id,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": f"{finding.title} ({finding.location})"},
            # No `help`. SARIF viewers render it as the recommendation panel,
            # and this SDK reports what a target does without advising how to
            # change it. An empty panel is better than a guessed one.
            "defaultConfiguration": {"level": SARIF_LEVEL},
            # No `security-severity`. GitHub ranks by it, and a number here
            # would be one this SDK made up - see `SARIF_LEVEL`.
            "properties": {"tags": ["security", f"web/{check}"]},
        }
    return list(seen.values())


def _result(finding: Finding, target: str) -> dict[str, Any]:
    return {
        "ruleId": finding.id,
        "level": SARIF_LEVEL,
        "message": {"text": f"{finding.title} — {finding.evidence}"},
        "locations": [
            {
                "physicalLocation": {"artifactLocation": {"uri": target}},
                "logicalLocations": [
                    {
                        "name": finding.location,
                        "fullyQualifiedName": f"{target}#{finding.location}",
                    }
                ],
            }
        ],
        # What lets a CI gate follow one alert across runs instead of
        # reporting it as new every time. The same job `Finding.id` does in
        # `RunDiff`, handed to a tool that keeps its own history.
        "partialFingerprints": {FINGERPRINT_KEY: finding.id},
        "properties": {
            "evidence": finding.evidence,
            "toolRefs": finding.tool_refs,
        },
    }


def _invocation(result: CheckResult) -> dict[str, Any]:
    """The part a CI gate must read before trusting an empty `results` list.

    `executionSuccessful` is false for a `failed` run - no tool measured
    anything, or every error was fatal. A `partial` run did produce findings,
    so it stays true and carries its notifications; the status in the
    property bag is what distinguishes it from a clean pass.
    """
    invocation: dict[str, Any] = {
        "executionSuccessful": result.status != "failed",
        "toolExecutionNotifications": [_notification(e) for e in result.errors],
        "properties": {
            "status": result.status,
            "toolsRan": result.tools_ran,
            "trace": [_step(s) for s in result.trace],
        },
    }
    if result.started_at:
        invocation["startTimeUtc"] = _utc(result.started_at)
    if result.finished_at:
        invocation["endTimeUtc"] = _utc(result.finished_at)
    return invocation


def _notification_descriptors(errors: Sequence[ErrorInfo]) -> list[dict[str, Any]]:
    """Declare every `E_*` code this run actually emitted.

    A notification's `descriptor` is a reference, and a reference to
    something the driver never declared is dangling - valid-looking JSON that
    a strict SARIF validator rejects. The codes are declared here, from the
    run itself, so the reference always resolves.
    """
    codes = sorted({e.code for e in errors if e.code})
    return [{"id": code} for code in codes]


def _notification(error: ErrorInfo) -> dict[str, Any]:
    """An `ErrorInfo` as SARIF sees it.

    Every one is `level: "error"`. A scope block or a timed-out probe is not
    a milder kind of problem than a crash - it is the same statement, that
    the SDK did not find out - and demoting any of them to a warning is how
    a report ends up looking cleaner than the run was.

    The tool name goes in the property bag rather than in `associatedRule`:
    that field references a *rule* in `driver.rules`, and a tool is not one
    of our rules.
    """
    notification: dict[str, Any] = {
        "level": "error",
        "message": {"text": error.message},
        "properties": {"kind": error.kind},
    }
    if error.code:
        notification["descriptor"] = {"id": error.code}
    if error.tool:
        notification["properties"]["tool"] = error.tool
    if error.step_ref:
        notification["properties"]["stepRef"] = error.step_ref
    if error.execution_ref:
        notification["properties"]["executionRef"] = error.execution_ref
    return notification


def _step(step: TraceStep) -> dict[str, Any]:
    """A trace step in the invocation property bag.

    SARIF has no native slot for "what the agent did, in order" - its
    `threadFlows` describe a data path through code, not an agent loop - so
    the trace goes in `properties` rather than being bent into a shape that
    means something else.
    """
    entry = {
        "id": step.id,
        "kind": step.kind,
        "name": step.name,
        "status": step.status,
        "summary": step.summary,
    }
    if step.code:
        entry["code"] = step.code
    if step.duration_ms is not None:
        entry["durationMs"] = step.duration_ms
    if step.execution_ref:
        entry["executionRef"] = step.execution_ref
    return entry


def _utc(moment: datetime) -> str:
    """SARIF wants ISO 8601 in UTC, ending in Z.

    A naive datetime is read as UTC rather than as local time: a report is
    read in a timezone that has nothing to do with where it was produced.
    """
    aware = moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    return aware.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# Convenience
# --------------------------------------------------------------------------


def summary_line(result: CheckResult) -> str:
    """One line for a terminal or a CI log.

    Errors are named before findings. A run that half worked must not read
    like a clean one, and the first thing on the line is what the reader
    needs to know about how far to trust the rest of it.
    """
    parts = [f"{result.check:8} {result.status:12} {result.target}"]
    if result.errors:
        parts.append(f"{len(result.errors)} error(s)")
    parts.append(f"{len(result.findings)} finding(s)")
    parts.append(f"{result.tools_ran} tool call(s)")
    return " | ".join(parts)


def summary_lines(results: Iterable[CheckResult]) -> str:
    return "\n".join(summary_line(r) for r in results)
