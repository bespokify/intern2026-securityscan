"""Tier 3 Clean Production Open-Source Repository False-Positive Audit (Stage 4 Task 4.3)."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from websecuritycheck.analysis.auth_guard import analyze_auth_guard_surface  # noqa: E402
from websecuritycheck.analysis.misconfig import scan_repository_misconfigurations  # noqa: E402
from websecuritycheck.analysis.secrets import scan_repository_secrets  # noqa: E402
from websecuritycheck.predeploy import build_predeploy_report  # noqa: E402

DEFAULT_REPORT_PATH = REPO_ROOT / ".pytest_cache" / "reports" / "tier3_clean_repos_eval.json"
DEFAULT_KNOWN_UPSTREAM_PATH = (
    REPO_ROOT / "test-targets" / "benchmarks" / "tier3_known_upstream.json"
)


def _load_known_upstream(path: Path | None) -> dict[str, list[dict[str, str]]]:
    if path is None or not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    repos = raw.get("repos")
    return repos if isinstance(repos, dict) else {}


def _matches_known_upstream(
    rule_id: str,
    location: str,
    entries: Sequence[dict[str, str]],
) -> bool:
    for entry in entries:
        prefix = str(entry.get("location_prefix") or "").strip()
        if prefix and entry.get("rule_id") == rule_id and location.startswith(prefix):
            return True
    return False


def evaluate_clean_repository(
    name: str,
    repo_path: str | Path,
    *,
    known_upstream_path: Path | None = DEFAULT_KNOWN_UPSTREAM_PATH,
) -> dict[str, Any]:
    """Run deterministic SDK static checks on a clean production repo and measure FP counts."""
    root = Path(repo_path).resolve()
    if not root.is_dir():
        raise ValueError(f"Clean benchmark repo does not exist: {root}")

    known_map = _load_known_upstream(known_upstream_path)
    known_entries = known_map.get(name, [])

    sec_res = scan_repository_secrets(root)
    ag_res = analyze_auth_guard_surface(root)
    misconfigs = scan_repository_misconfigurations(root)

    report = build_predeploy_report(
        target_url=f"https://{name}.clean-benchmark.local",
        mode="TIER3_CLEAN_REPO_AUDIT",
        secret_findings=sec_res.findings,
        auth_guard_anomalies=ag_res.anomalies,
        misconfig_findings=misconfigs,
        source_dir=root,
    )

    by_severity: dict[str, int] = {
        lvl: 0 for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
    }
    by_layer: Counter[str] = Counter()
    crit_high_samples: list[dict[str, Any]] = []
    known_upstream_tp = 0

    for uf in report.findings:
        for layer in uf.source_layers:
            by_layer[layer] += 1
        if uf.severity in {"CRITICAL", "HIGH"} and _matches_known_upstream(
            uf.rule_id, uf.location, known_entries
        ):
            known_upstream_tp += 1
            continue
        by_severity[uf.severity] = by_severity.get(uf.severity, 0) + 1
        if uf.severity in {"CRITICAL", "HIGH"}:
            crit_high_samples.append(
                {
                    "finding_id": uf.finding_id,
                    "severity": uf.severity,
                    "rule_id": uf.rule_id,
                    "location": uf.location,
                    "title": uf.title,
                }
            )

    unaccounted_crit_high_fp = by_severity["CRITICAL"] + by_severity["HIGH"]
    passed = unaccounted_crit_high_fp == 0
    return {
        "name": name,
        "path": str(root),
        "total_findings": len(report.findings),
        "suppressed_count": report.suppressed_count,
        "by_severity": by_severity,
        "by_layer": dict(sorted(by_layer.items())),
        "known_upstream_tp": known_upstream_tp,
        "unaccounted_crit_high_fp": unaccounted_crit_high_fp,
        "passed_zero_crit_high_fp": passed,
        "crit_high_samples": crit_high_samples[:20],
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Tier 3 Clean Production Repo FP Audit (target: 0 CRITICAL/HIGH FP)"
    )
    parser.add_argument(
        "--repos",
        nargs="+",
        required=True,
        metavar="NAME=PATH",
        help="One or more clean repos (e.g. fastapi=/path/to/repo realworld=/path/to/repo)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT_PATH,
        help="Output JSON report path",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    entries: list[dict[str, Any]] = []
    all_passed = True
    for item in args.repos:
        if "=" not in item:
            raise SystemExit(f"Expected NAME=PATH for --repos, got {item!r}")
        name, raw_path = item.split("=", 1)
        res = evaluate_clean_repository(name.strip(), raw_path.strip())
        entries.append(res)
        if not res["passed_zero_crit_high_fp"]:
            all_passed = False
        sev = res["by_severity"]
        print(
            f"[{res['name']}] CRITICAL={sev['CRITICAL']} HIGH={sev['HIGH']} "
            f"MEDIUM={sev['MEDIUM']} LOW={sev['LOW']} INFO={sev['INFO']} "
            f"-> {'PASS' if res['passed_zero_crit_high_fp'] else 'FAIL'}"
        )

    payload = {
        "schema": "websecuritycheck.tier3_clean_repos.v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "all_passed": all_passed,
        "repos": entries,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Tier 3 clean-repo FP audit written to: {args.output}")
    return 0 if all_passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
