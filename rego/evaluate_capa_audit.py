#!/usr/bin/env python3
"""Evaluate AI audit nonconformities and CAPA closure controls with Conftest."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_DATA = Path("governance/ai-capa-audit-trail.json")
DEFAULT_REGO = Path("rego/ai_capa_audit_check.rego")
DEFAULT_NAMESPACE = "ai.capa_audit"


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
    parser = argparse.ArgumentParser(description="Evaluate AI CAPA audit trail with Conftest.")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--rego", type=Path, default=DEFAULT_REGO)
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--fail-on-violation", action="store_true")
    args = parser.parse_args()

    if not args.data.exists():
        print(f"Error: CAPA audit file not found: {args.data}", file=sys.stderr)
        sys.exit(1)
    if not args.rego.exists():
        print(f"Error: Rego file not found: {args.rego}", file=sys.stderr)
        sys.exit(1)

    payload = json.loads(args.data.read_text(encoding="utf-8-sig"))
    items = payload.get("items", [])
    findings_by_id = run_conftest(args.data, args.rego, args.namespace)

    lines = [
        "| CAPA ID | System ID | System Name | Severity | Status | Owner | Root Cause | SLA Overdue | Verified | Audit Gate Status | Findings |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    pass_count = 0
    fail_count = 0

    for item in items:
        cid = str(item.get("capa_id", "")).strip()
        sid = str(item.get("system_id", "")).strip()
        name = str(item.get("system_name", "")).replace("|", "\\|")
        sev = str(item.get("severity", "")).strip()
        status_val = str(item.get("status", "")).strip()
        owner = "Yes" if item.get("owner_assigned") else "No"
        rca = "Yes" if item.get("root_cause_documented") else "No"
        overdue = "Yes" if item.get("sla_overdue") else "No"
        verified = "Yes" if item.get("independent_verification_passed") else "No"

        findings = findings_by_id.get("SCHEMA-ERR", []) + findings_by_id.get(cid, [])
        gate_status = "FAIL" if findings else "PASS"
        if findings:
            fail_count += 1
        else:
            pass_count += 1

        findings_cell = "<br>".join(findings) if findings else "CAPA governance & SLA controls satisfied"
        lines.append(
            f"| `{cid}` | `{sid}` | {name} | `{sev}` | `{status_val}` | {owner} | {rca} | {overdue} | {verified} | **{gate_status}** | {findings_cell} |"
        )

    table = "\n".join(lines)
    print(table)
    print(f"\nCAPA Audit Summary: {pass_count} passed, {fail_count} failed", file=sys.stderr)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(table + "\n", encoding="utf-8")

    if args.fail_on_violation and fail_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
