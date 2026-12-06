#!/usr/bin/env python3
"""Evaluate AI fairness, bias, and impact assessments with Conftest."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_DATA = Path("governance/ai-bias-assessments.json")
DEFAULT_REGO = Path("rego/ai_ethics_bias_check.rego")
DEFAULT_NAMESPACE = "ai.ethics_bias"


def run_conftest(data_path: Path, rego_path: Path, namespace: str) -> dict[str, list[str]]:
    if shutil.which("conftest") is None:
        print("Error: 'conftest' was not found in PATH.", file=sys.stderr)
        sys.exit(1)

    cmd = [
        "conftest",
        "test",
        str(data_path),
        "-p",
        str(rego_path),
        "--namespace",
        namespace,
        "--output",
        "json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)

    if not proc.stdout.strip():
        if proc.returncode not in (0, 1):
            print(f"Error running conftest: {proc.stderr.strip()}", file=sys.stderr)
            sys.exit(proc.returncode or 1)
        return {}

    report = json.loads(proc.stdout)
    findings_by_id: dict[str, list[str]] = {}

    for entry in report:
        for bucket in ("failures", "warnings"):
            for item in entry.get(bucket, []):
                msg = item.get("msg", "").strip()
                prefix = msg.split(" ", 1)[0] if msg else "GLOBAL"
                findings_by_id.setdefault(prefix, []).append(msg)

    return findings_by_id


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate AI ethics and bias assessments.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--rego", type=Path, default=DEFAULT_REGO)
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--fail-on-violation", action="store_true")
    args = parser.parse_args()

    if not args.data.exists():
        print(f"Error: Assessment file not found: {args.data}", file=sys.stderr)
        sys.exit(1)
    if not args.rego.exists():
        print(f"Error: Rego file not found: {args.rego}", file=sys.stderr)
        sys.exit(1)

    payload = json.loads(args.data.read_text(encoding="utf-8-sig"))
    assessments = payload.get("assessments", [])
    findings_by_id = run_conftest(args.data, args.rego, args.namespace)

    lines = [
        "| Assessment ID | System ID | System Name | Risk Tier | AIA Done | Parity Ratio | Equal Opp. | Recourse / Appeal | Ethics Status | Findings |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    pass_count = 0
    fail_count = 0

    for item in assessments:
        aid = str(item.get("assessment_id", "")).strip()
        sid = str(item.get("system_id", "")).strip()
        name = str(item.get("system_name", "")).replace("|", "\\|")
        tier = str(item.get("risk_tier", "")).strip()
        aia = "Yes" if item.get("algorithmic_impact_assessment_completed") else "No"
        fm = item.get("fairness_metrics", {})
        dp = f"{fm.get('demographic_parity_ratio', 0):.2f}"
        eo = f"{fm.get('equal_opportunity_ratio', 0):.2f}"
        recourse = "Yes" if item.get("transparency_and_recourse", {}).get("human_appeal_or_override_available") else "No"

        findings = findings_by_id.get("SCHEMA-ERR", []) + findings_by_id.get(aid, [])
        status = "FAIL" if findings else "PASS"
        if findings:
            fail_count += 1
        else:
            pass_count += 1

        findings_cell = "<br>".join(findings) if findings else "All ethics, fairness, and AIA checks passed"
        lines.append(
            f"| `{aid}` | `{sid}` | {name} | `{tier}` | {aia} | `{dp}` | `{eo}` | {recourse} | **{status}** | {findings_cell} |"
        )

    table = "\n".join(lines)
    print(table)
    print(f"\nEthics & Bias Summary: {pass_count} passed, {fail_count} failed", file=sys.stderr)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(table + "\n", encoding="utf-8")

    if args.fail_on_violation and fail_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
