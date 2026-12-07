"""Aggregate Stage 9 (Tier 1 Labs) and Stage 10 (Real-World) A05 reports into Markdown."""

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
    if isinstance(val, (int, float)):
        return f"{val:.2%}"
    return "-"


def _format_labs_rows(payload: Mapping[str, Any]) -> list[str]:
    rows: list[str] = []
    modes = payload.get("modes") or {}
    for mode_name in ("whitebox", "blackbox"):
        for entry in modes.get(mode_name, []):
            target = entry.get("target", "unknown")
            rows.append(
                f"| Tier 1 Lab (`{target}`) | {mode_name.upper()} | "
                f"{entry.get('tp', 0)}/{entry.get('tp', 0) + entry.get('fn', 0)} | "
                f"{entry.get('fp', 0)} | {_fmt_pct(entry.get('precision'))} | "
                f"{_fmt_pct(entry.get('recall'))} | - | OK |"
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
                f"| {display} | {mode_name.upper()} | - | - | - | - | - | MISSING |"
            )
            continue
        extra_count = (
            entry.get("total_a05_findings", "-")
            if mode_name == "whitebox"
            else entry.get("unique_signal_count", "-")
        )
        rows.append(
            f"| {display} | {mode_name.upper()} | "
            f"{entry.get('tp', 0)}/{entry.get('tp', 0) + entry.get('fn', 0)} | "
            f"{entry.get('fp', 0)} | {_fmt_pct(entry.get('precision'))} | "
            f"{_fmt_pct(entry.get('recall'))} | "
            f"findings={extra_count}, cves={entry.get('cve_count', 0)} | OK |"
        )
    return rows


def build_milestone_summary_markdown(report_paths: Mapping[str, Path]) -> str:
    """Build a Markdown milestone summary table from available JSON eval reports."""
    lines = [
        "# OWASP A05:2025 Detection Expansion — Milestone Summary",
        "",
        f"Generated at: `{datetime.now(UTC).isoformat()}`",
        "",
        "| Target | Mode | TP/Expected | FP | Precision | Recall | Notes | Status |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :--- | :---: |",
    ]

    labs_path = report_paths.get("a05_labs")
    if labs_path is not None and labs_path.is_file():
        lines.extend(_format_labs_rows(json.loads(labs_path.read_text(encoding="utf-8"))))
    else:
        lines.append("| Tier 1 Labs (`a05-labs`) | BOTH | - | - | - | - | - | MISSING |")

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
            lines.append(f"| {label} | BOTH | - | - | - | - | - | MISSING |")

    lines.append("")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint to generate the Stage 10 Markdown milestone report."""
    parser = argparse.ArgumentParser(
        description="Aggregate Stage 9 + Stage 10 A05 eval JSON reports into Markdown"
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
    }
    markdown = build_milestone_summary_markdown(report_paths)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(markdown, encoding="utf-8")
    print(markdown)
    print(f"Milestone report written to: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
