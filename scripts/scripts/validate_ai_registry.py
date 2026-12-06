#!/usr/bin/env python3
"""Evaluate the statewide AI system registry with Conftest and output a Markdown compliance table."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_REGISTRY = Path("registry/ai-systems-registry.json")
DEFAULT_REGO = Path("rego/ai_registry_check.rego")
DEFAULT_NAMESPACE = "ai.registry"


def run_conftest(registry_path: Path, rego_path: Path, namespace: str) -> dict[str, list[str]]:
    if shutil.which("conftest") is None:
        print("Error: 'conftest' was not found in PATH.", file=sys.stderr)
        sys.exit(1)

    cmd = [
        "conftest",
        "test",
        str(registry_path),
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
    parser = argparse.ArgumentParser(description="Validate AI system registry with Conftest.")
    parser.add_argument("--registry", type=Path, default=DEFAULT_REGISTRY)
    parser.add_argument("--rego", type=Path, default=DEFAULT_REGO)
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--fail-on-violation", action="store_true")
    args = parser.parse_args()

    if not args.registry.exists():
        print(f"Error: Registry file not found: {args.registry}", file=sys.stderr)
        sys.exit(1)
    if not args.rego.exists():
        print(f"Error: Rego file not found: {args.rego}", file=sys.stderr)
        sys.exit(1)

    data = json.loads(args.registry.read_text(encoding="utf-8-sig"))
    systems = data.get("systems", [])
    findings_by_id = run_conftest(args.registry, args.rego, args.namespace)

    lines = [
        "| System ID | System Name | Agency | Stage | Risk Tier | Model / Approved | STARR | GTA Pre-Review | HITL | OSCAL Controls | Rego Status | Findings |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    pass_count = 0
    fail_count = 0

    for sys_item in systems:
        sid = str(sys_item.get("system_id", "")).strip()
        name = str(sys_item.get("system_name", "")).replace("|", "\\|")
        agency = str(sys_item.get("agency", "")).replace("|", "\\|")
        stage = str(sys_item.get("lifecycle_stage", "")).strip()
        tier = str(sys_item.get("risk_tier", "")).strip()
        model_info = f"`{sys_item.get('model_id')}` ({'Yes' if sys_item.get('approved_model_version') else 'No'})"
        starr = "Yes" if sys_item.get("starr_reported") else "No"
        pre_rev = "Yes" if sys_item.get("pre_procurement_gta_review", {}).get("completed") else "No"
        hitl = "Yes" if sys_item.get("human_oversight", {}).get("hitl_configured") else "No"
        oscal_ctrls = ", ".join(f"`{c}`" for c in sys_item.get("audit_and_eval", {}).get("control_refs", [])) or "—"

        sys_findings = findings_by_id.get("SCHEMA-ERR", []) + findings_by_id.get(sid, [])
        status = "FAIL" if sys_findings else "PASS"
        if sys_findings:
            fail_count += 1
        else:
            pass_count += 1

        findings_cell = "<br>".join(sys_findings) if sys_findings else "All registry & policy checks passed"
        lines.append(
            f"| `{sid}` | {name} | {agency} | `{stage}` | `{tier}` | {model_info} | {starr} | {pre_rev} | {hitl} | {oscal_ctrls} | **{status}** | {findings_cell} |"
        )

    table = "\n".join(lines)
    print(table)
    print(f"\nRegistry Summary: {pass_count} passed, {fail_count} failed", file=sys.stderr)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(table + "\n", encoding="utf-8")

    if args.fail_on_violation and fail_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
