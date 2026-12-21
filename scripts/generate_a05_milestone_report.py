"""Aggregate Tier 1 Labs, Tier 2 Real-World (M2/Canary/M3), and Tier 3 Clean Repo reports."""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORTS_DIR = REPO_ROOT / ".pytest_cache" / "reports"
DEFAULT_OUTPUT_NAME = "a05_milestone_summary.md"


def _fmt_pct(val: Any) -> str:
    if val is None:
        return "N/A"
    if isinstance(val, (int, float)):
        return f"{val:.2%}"
    return "N/A"


def _format_labs_rows(payload: Mapping[str, Any]) -> list[str]:
    rows: list[str] = []
    modes = payload.get("modes") or {}
    for mode_name in ("whitebox", "blackbox"):
        for entry in modes.get(mode_name, []):
            target = entry.get("target", "unknown")
            tp = entry.get("tp", 0)
            fn = entry.get("fn", 0)
            fp = entry.get("fp", 0)
            prec = entry.get("precision")
            if tp == 0 and fp == 0:
                prec = None
            rows.append(
                f"| Tier 1 Lab (`{target}`) | {mode_name.upper()} | "
                f"{tp}/{tp + fn} | {entry.get('hard_negative_fp', fp)} | "
                f"{entry.get('trivial_negative_fp', 0)} | "
                f"{entry.get('unlabeled_extra_findings', 0)} | "
                f"{_fmt_pct(prec)} | {_fmt_pct(entry.get('recall'))} | - | OK |"
            )
    return rows


def _format_benchmark_rows(name: str, payload: Mapping[str, Any]) -> list[str]:
    rows: list[str] = []
    display = str(payload.get("display_name") or name)
    modes = payload.get("modes") or {}
    for mode_name in ("whitebox", "blackbox"):
        entry = modes.get(mode_name)
        if not isinstance(entry, Mapping):
            rows.append(
                f"| {display} | {mode_name.upper()} | - | - | - | - | - | - | - | MISSING |"
            )
            continue
        tp = entry.get("tp", 0)
        fn = entry.get("fn", 0)
        fp = entry.get("fp", 0)
        prec = entry.get("precision")
        if tp == 0 and fp == 0:
            prec = None
        extra_findings = entry.get("unlabeled_extra_findings", "-")
        total_count = (
            entry.get("total_a05_findings", "-")
            if mode_name == "whitebox"
            else entry.get("unique_signal_count", "-")
        )
        rows.append(
            f"| {display} | {mode_name.upper()} | "
            f"{tp}/{tp + fn} | {entry.get('hard_negative_fp', 0)} | "
            f"{entry.get('trivial_negative_fp', fp)} | {extra_findings} | "
            f"{_fmt_pct(prec)} | {_fmt_pct(entry.get('recall'))} | "
            f"total={total_count}, cves={entry.get('cve_count', 0)} | OK |"
        )
    return rows


def build_milestone_summary_markdown(report_paths: Mapping[str, Path]) -> str:
    """Build a 3-Tier Markdown milestone summary from available JSON eval reports."""
    lines = [
        "# WebSecuritySDK — 3-Tier Benchmark Milestone Summary",
        "",
        f"Generated at: `{datetime.now(UTC).isoformat()}`",
        "",
        "## Tier 1 & Tier 2 — Detection Recall & False Positives",
        "",
        "| Target | Mode | TP/Expected | Hard-Neg FP | Trivial-Neg FP | Extra Findings "
        "| Precision | Recall | Notes | Status |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :---: |",
    ]

    labs_path = report_paths.get("a05_labs")
    if labs_path is not None and labs_path.is_file():
        lines.extend(_format_labs_rows(json.loads(labs_path.read_text(encoding="utf-8"))))
    else:
        lines.append("| Tier 1 Labs (`a05-labs`) | BOTH | - | - | - | - | - | - | - | MISSING |")

    for key, label in (
        ("juiceshop", "OWASP Juice Shop"),
        ("pygoat", "OWASP PyGoat"),
        ("dvna", "DVNA"),
    ):
        path = report_paths.get(key)
        if path is not None and path.is_file():
            payload = json.loads(path.read_text(encoding="utf-8"))
            lines.extend(_format_benchmark_rows(label, payload))
        else:
            lines.append(f"| {label} | BOTH | - | - | - | - | - | - | - | MISSING |")

    m3_path = report_paths.get("m3_benchmarks")
    if m3_path is not None and m3_path.is_file():
        m3_payload = json.loads(m3_path.read_text(encoding="utf-8"))
        lines.extend(
            [
                "",
                "## Tier 2 — Live Module 3 Confirmed Verification",
                "",
                "| Target | Confirmed/Expected | FP | Precision | Recall | Status |",
                "| :--- | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for target_entry in m3_payload.get("targets", []):
            score = target_entry.get("score") or {}
            tp = score.get("tp", 0)
            fn = score.get("fn", 0)
            lines.append(
                f"| {target_entry.get('display_name', target_entry.get('target'))} | "
                f"{tp}/{tp + fn} | {score.get('fp', 0)} | "
                f"{_fmt_pct(score.get('precision'))} | {_fmt_pct(score.get('recall'))} | "
                f"{target_entry.get('status', 'OK')} |"
            )

    cmp_path = report_paths.get("m3_risk_comparison")
    if cmp_path is not None and cmp_path.is_file():
        cmp_payload = json.loads(cmp_path.read_text(encoding="utf-8"))
        lines.extend(
            [
                "",
                "## Tier 2 — Risk Profile Comparison (LOW vs MEDIUM)",
                "",
                "| Target | LOW TP (Time) | MEDIUM TP (Time) | Delta TP | Delta FP "
                "| Changed (New / Lost) |",
                "| :--- | :---: | :---: | :---: | :---: | :--- |",
            ]
        )
        for row in cmp_payload.get("targets", []):
            total = row.get("total_cases", 0)
            new_ids = ", ".join(row.get("newly_confirmed_ids") or []) or "-"
            lost_ids = row.get("lost_confirmed_ids") or []
            if lost_ids:
                lost_str = f"lost: {', '.join(lost_ids)}"
                new_ids = f"{new_ids} ({lost_str})" if new_ids != "-" else lost_str
            low_t = row.get("low_elapsed_s")
            med_t = row.get("medium_elapsed_s")
            low_meta = f"{low_t}s" if low_t is not None else f"{row.get('low_requests', 0)} reqs"
            med_meta = f"{med_t}s" if med_t is not None else f"{row.get('medium_requests', 0)} reqs"
            lines.append(
                f"| {row.get('display_name', row.get('target'))} | "
                f"{row.get('low_tp', 0)}/{total} ({low_meta}) | "
                f"{row.get('medium_tp', 0)}/{total} ({med_meta}) | "
                f"{row.get('delta_tp', 0):+d} | {row.get('delta_fp', 0):+d} | {new_ids} |"
            )

    cve_nuc_path = report_paths.get("cve_nuclei")
    if cve_nuc_path is not None and cve_nuc_path.is_file():
        cn_payload = json.loads(cve_nuc_path.read_text(encoding="utf-8"))
        sc = cn_payload.get("offline_manifest_score") or {}
        tp = sc.get("tp", 0)
        fn = sc.get("fn", 0)
        lines.extend(
            [
                "",
                "## Tier 2B — CVE Intelligence & Nuclei Safe-Check Benchmark",
                "",
                "| Suite | TP/Expected | FP | Precision | Recall |",
                "| :--- | :---: | :---: | :---: | :---: |",
                f"| Offline Manifest CVE Fixtures | {tp}/{tp + fn} | {sc.get('fp', 0)} | "
                f"{_fmt_pct(sc.get('precision'))} | {_fmt_pct(sc.get('recall'))} |",
            ]
        )
        live_nuc = cn_payload.get("live_nuclei") or []
        if live_nuc:
            lines.extend(
                [
                    "",
                    "| Nuclei Check ID | Status | Matched | Expected |",
                    "| :--- | :---: | :---: | :---: |",
                ]
            )
            for nr in live_nuc:
                lines.append(
                    f"| `{nr.get('id')}` | {nr.get('status')} | "
                    f"{nr.get('matched', '-')} | {nr.get('expected', '-')} |"
                )

    tier3_path = report_paths.get("tier3_clean_repos")
    if tier3_path is not None and tier3_path.is_file():
        t3_payload = json.loads(tier3_path.read_text(encoding="utf-8"))
        lines.extend(
            [
                "",
                "## Tier 3 — Clean Production Open-Source Repo FP Audit",
                "",
                (
                    "| Repository | CRITICAL FP | HIGH FP | MEDIUM | LOW/INFO | "
                    "Known Upstream TP | Gate |"
                ),
                "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for repo_entry in t3_payload.get("repos", []):
            sev = repo_entry.get("by_severity") or {}
            crit = sev.get("CRITICAL", 0)
            high = sev.get("HIGH", 0)
            upstream_tp = repo_entry.get("known_upstream_tp", 0)
            status = "PASS (0 CRIT/HIGH FP)" if (crit == 0 and high == 0) else "FAIL"
            lines.append(
                f"| `{repo_entry.get('name')}` | {crit} | {high} | "
                f"{sev.get('MEDIUM', 0)} | {sev.get('LOW', 0) + sev.get('INFO', 0)} | "
                f"{upstream_tp} | {status} |"
            )

    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint to generate the 3-Tier Markdown milestone report."""
    parser = argparse.ArgumentParser(
        description="Aggregate 3-Tier benchmark eval JSON reports into Markdown"
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=DEFAULT_REPORTS_DIR,
        help="Directory containing *_eval.json reports",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output Markdown file path (default: <reports-dir>/a05_milestone_summary.md)",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    reports_dir: Path = args.reports_dir
    output_path: Path = args.output or (reports_dir / DEFAULT_OUTPUT_NAME)
    report_paths = {
        "a05_labs": reports_dir / "a05_labs_eval.json",
        "juiceshop": reports_dir / "juiceshop_a05_eval.json",
        "pygoat": reports_dir / "pygoat_a05_eval.json",
        "dvna": reports_dir / "dvna_a05_eval.json",
        "m3_benchmarks": reports_dir / "m3_benchmarks_eval.json",
        "m3_risk_comparison": reports_dir / "m3_risk_comparison_eval.json",
        "cve_nuclei": reports_dir / "cve_nuclei_eval.json",
        "tier3_clean_repos": reports_dir / "tier3_clean_repos_eval.json",
    }
    markdown = build_milestone_summary_markdown(report_paths)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(markdown, encoding="utf-8")
    print(markdown)
    print(f"Milestone report written to: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
