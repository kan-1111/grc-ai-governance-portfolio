#!/usr/bin/env python3
"""Run all four GRC AI Governance Conftest gates and build an executive summary."""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

GATES = [
    {
        "project": "Project 3: Statewide AI Inventory & STARR Catalog",
        "script": "scripts/validate_ai_registry.py",
        "report": "reports/ai-registry-report.md",
        "frameworks": "GTA SS-25-001 (STARR), PS-23-001, GS-25-001, PS-08-005",
    },
    {
        "project": "Project 1: Enterprise AI Governance & Review Board Gate",
        "script": "scripts/evaluate_review_gate.py",
        "report": "reports/ai-review-gate-report.md",
        "frameworks": "GTA PS-23-001, GS-25-001, GCDPA, OIS Review Board",
    },
    {
        "project": "Project 2: Algorithmic Ethics, Bias & Impact Assessment",
        "script": "scripts/evaluate_ethics_bias.py",
        "report": "reports/ai-ethics-bias-report.md",
        "frameworks": "GTA GS-25-001, GS-23-001, NIST AI RMF (MEASURE / MANAGE)",
    },
    {
        "project": "Project 4: Continuous Audit & Corrective Action (CAPA)",
        "script": "scripts/evaluate_capa_audit.py",
        "report": "reports/ai-capa-audit-report.md",
        "frameworks": "ISO/IEC 42001 (Clauses 9 & 10), NIST AI RMF MANAGE, GTA PS-08-005",
    },
]


def main() -> None:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Executive AI Governance & Policy-as-Code Summary",
        "",
        f"**Run Timestamp:** `{timestamp}`  ",
        "**Engine:** Open Policy Agent (Conftest / Rego v1) + OSCAL Traceability",
        "",
        "| Governance Domain | Framework Alignment | Gate Result | Report Artifact |",
        "| :--- | :--- | :--- | :--- |",
    ]

    for gate in GATES:
        script_path = Path(gate["script"])
        if not script_path.exists():
            # Fallback if script still resides in nested scripts/scripts/
            alt_path = Path("scripts") / script_path
            if alt_path.exists():
                script_path = alt_path

        cmd = [sys.executable, str(script_path), "--out", gate["report"]]
        proc = subprocess.run(cmd, capture_output=True, text=True)

        summary_line = "Executed"
        for line in proc.stderr.splitlines():
            if "Summary:" in line:
                summary_line = line.split("Summary:", 1)[1].strip()
                break

        if proc.returncode not in (0, 1) and not Path(gate["report"]).exists():
            summary_line = f"Error (exit {proc.returncode})"

        lines.append(
            f"| {gate['project']} | {gate['frameworks']} | `{summary_line}` | [`{gate['report']}`](../{gate['report']}) |"
        )

    out_path = Path("reports/executive-governance-summary.md")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
