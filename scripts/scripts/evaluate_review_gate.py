#!/usr/bin/env python3
"""Evaluate AI Review Board intake requests with Conftest and write a Markdown gate report."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_QUEUE = Path("governance/ai-intake-requests.json")
DEFAULT_REGO = Path("rego/ai_review_gate.rego")
DEFAULT_NAMESPACE = "ai.review_gate"


def run_conftest(queue_path: Path, rego_path: Path, namespace: str) -> dict[str, list[str]]:
    if shutil.which("conftest") is None:
        print("Error: 'conftest' was not found in PATH.", file=sys.stderr)
        sys.exit(1)

    cmd = [
        "conftest",
        "test",
        str(queue_path),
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
    findings_by_req: dict[str, list[str]] = {}

    for entry in report:
        for bucket in ("failures", "warnings"):
            for item in entry.get(bucket, []):
                msg = item.get("msg", "").strip()
                prefix = msg.split(" ", 1)[0] if msg else "GLOBAL"
                findings_by_req.setdefault(prefix, []).append(msg)

    return findings_by_req


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate AI intake requests with Conftest.")
    parser.add_argument("--queue", type=Path, default=DEFAULT_QUEUE)
    parser.add_argument("--rego", type=Path, default=DEFAULT_REGO)
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--fail-on-block", action="store_true")
    args = parser.parse_args()

    if not args.queue.exists():
        print(f"Error: Intake queue not found: {args.queue}", file=sys.stderr)
        sys.exit(1)
    if not args.rego.exists():
        print(f"Error: Rego file not found: {args.rego}", file=sys.stderr)
        sys.exit(1)

    data = json.loads(args.queue.read_text(encoding="utf-8-sig"))
    submissions = data.get("submissions", [])
    findings_by_req = run_conftest(args.queue, args.rego, args.namespace)

    lines = [
        "| Intake ID | System ID | System Name | Target Stage | Risk Tier | PII / Sensitive | STARR | GTA Pre-Review | Board Decision | Gate Blockers |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    approved_count = 0
    blocked_count = 0

    for req in submissions:
        iid = str(req.get("intake_id", "")).strip()
        sid = str(req.get("system_id", "")).strip()
        name = str(req.get("system_name", "")).replace("|", "\\|")
        stage = str(req.get("requested_stage", "")).strip()
        tier = str(req.get("risk_tier", "")).strip()
        pii = "Yes" if req.get("processes_sensitive_or_pii") else "No"
        starr = "Yes" if req.get("starr_entry_exists") else "No"
        pre_rev = "Yes" if req.get("pre_procurement_gta_review_completed") else "No"

        blockers = findings_by_req.get("SCHEMA-ERR", []) + findings_by_req.get(iid, [])
        decision = "BLOCKED" if blockers else "APPROVED"
        if blockers:
            blocked_count += 1
        else:
            approved_count += 1

        blockers_cell = "<br>".join(blockers) if blockers else "All intake & Review Board criteria met"
        lines.append(
            f"| `{iid}` | `{sid}` | {name} | `{stage}` | `{tier}` | {pii} | {starr} | {pre_rev} | **{decision}** | {blockers_cell} |"
        )

    table = "\n".join(lines)
    print(table)
    print(f"\nReview Gate Summary: {approved_count} approved, {blocked_count} blocked", file=sys.stderr)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(table + "\n", encoding="utf-8")

    if args.fail_on_block and blocked_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
