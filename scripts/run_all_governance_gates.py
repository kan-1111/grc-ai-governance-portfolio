#!/usr/bin/env python3
"""Run all four GRC AI Governance Conftest gates and build Markdown + HTML dashboards."""

from __future__ import annotations

import html
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

GATES = [
    {
        "key": "registry",
        "project": "Project 3: Statewide AI Inventory & STARR Catalog",
        "short_name": "STARR Inventory",
        "script": "scripts/validate_ai_registry.py",
        "report": "reports/ai-registry-report.md",
        "frameworks": "GTA SS-25-001 (STARR), PS-23-001, GS-25-001, PS-08-005",
    },
    {
        "key": "review_gate",
        "project": "Project 1: Enterprise AI Governance & Review Board Gate",
        "short_name": "Review Board Gate",
        "script": "scripts/evaluate_review_gate.py",
        "report": "reports/ai-review-gate-report.md",
        "frameworks": "GTA PS-23-001, GS-25-001, GCDPA, OIS Review Board",
    },
    {
        "key": "ethics_bias",
        "project": "Project 2: Algorithmic Ethics, Bias & Impact Assessment",
        "short_name": "Ethics & Bias (AIA)",
        "script": "scripts/evaluate_ethics_bias.py",
        "report": "reports/ai-ethics-bias-report.md",
        "frameworks": "GTA GS-25-001, GS-23-001, NIST AI RMF (MEASURE / MANAGE)",
    },
    {
        "key": "capa_audit",
        "project": "Project 4: Continuous Audit & Corrective Action (CAPA)",
        "short_name": "ISO 42001 CAPA",
        "script": "scripts/evaluate_capa_audit.py",
        "report": "reports/ai-capa-audit-report.md",
        "frameworks": "ISO/IEC 42001 (Clauses 9 & 10), NIST AI RMF MANAGE, GTA PS-08-005",
    },
]


def parse_markdown_table(md_text: str) -> list[dict[str, str]]:
    lines = [line.strip() for line in md_text.splitlines() if line.strip().startswith("|")]
    if len(lines) < 3:
        return []
    headers = [cell.strip().strip("`") for cell in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []
    for line in lines[2:]:
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) == len(headers):
            rows.append(dict(zip(headers, cells)))
    return rows


def clean_val(val: str) -> str:
    return val.replace("**", "").replace("`", "").strip()


def build_html_dashboard(
    timestamp: str,
    gate_summaries: list[dict[str, str]],
    parsed_tables: dict[str, list[dict[str, str]]],
) -> str:
    # Map unified system posture across all 4 gates
    systems_map: dict[str, dict] = {}
    all_findings: list[dict[str, str]] = []

    for gate_key, rows in parsed_tables.items():
        for row in rows:
            sid = clean_val(row.get("System ID", "UNKNOWN"))
            sname = clean_val(row.get("System Name", sid))
            entry = systems_map.setdefault(
                sid,
                {
                    "system_id": sid,
                    "system_name": sname,
                    "stage": "-",
                    "risk_tier": "-",
                    "registry": "N/A",
                    "review_gate": "N/A",
                    "ethics_bias": "N/A",
                    "capa_audit": "N/A",
                },
            )
            if "Stage" in row:
                entry["stage"] = clean_val(row["Stage"])
            elif "Target Stage" in row:
                entry["stage"] = clean_val(row["Target Stage"])
            if "Risk Tier" in row:
                entry["risk_tier"] = clean_val(row["Risk Tier"])

            status_raw = (
                row.get("Rego Status")
                or row.get("Board Decision")
                or row.get("Ethics Status")
                or row.get("Audit Gate Status")
                or "UNKNOWN"
            )
            status = clean_val(status_raw)
            entry[gate_key] = status

            findings_raw = row.get("Findings") or row.get("Gate Blockers") or ""
            if status in {"FAIL", "BLOCKED"} and findings_raw:
                for msg in findings_raw.split("<br>"):
                    msg_clean = clean_val(msg)
                    if msg_clean:
                        all_findings.append(
                            {
                                "gate": gate_key,
                                "system_id": sid,
                                "system_name": sname,
                                "status": status,
                                "message": msg_clean,
                            }
                        )

    total_systems = len(systems_map)
    fully_compliant = sum(
        1
        for s in systems_map.values()
        if all(s[g] in {"PASS", "APPROVED"} for g in ("registry", "review_gate", "ethics_bias", "capa_audit"))
    )
    total_violations = len(all_findings)

    def badge(status: str) -> str:
        s = status.upper()
        if s in {"PASS", "APPROVED"}:
            cls = "badge-pass"
        elif s in {"FAIL", "BLOCKED"}:
            cls = "badge-fail"
        else:
            cls = "badge-neutral"
        return f'<span class="badge {cls}">{html.escape(s)}</span>'

    def risk_badge(tier: str) -> str:
        t = tier.lower()
        cls = "risk-high" if t in {"high", "critical"} else ("risk-mod" if t == "moderate" else "risk-low")
        return f'<span class="risk {cls}">{html.escape(tier.upper())}</span>'

    gate_cards_html = []
    for gs in gate_summaries:
        res = gs["result"]
        has_fail = any(w in res.lower() for w in ("1 failed", "2 failed", "3 failed", "blocked", "error"))
        border_cls = "card-warn" if has_fail else "card-ok"
        gate_cards_html.append(
            f"""
            <div class="gate-card {border_cls}">
              <div class="gate-title">{html.escape(gs['project'])}</div>
              <div class="gate-result">{html.escape(res)}</div>
              <div class="gate-fw">{html.escape(gs['frameworks'])}</div>
            </div>
            """
        )

    matrix_rows_html = []
    for sid, s in sorted(systems_map.items()):
        overall_fail = any(s[g] in {"FAIL", "BLOCKED"} for g in ("registry", "review_gate", "ethics_bias", "capa_audit"))
        row_state = "fail" if overall_fail else "pass"
        matrix_rows_html.append(
            f"""
            <tr data-state="{row_state}">
              <td><code>{html.escape(sid)}</code></td>
              <td><strong>{html.escape(s['system_name'])}</strong></td>
              <td><code>{html.escape(s['stage'])}</code></td>
              <td>{risk_badge(s['risk_tier'])}</td>
              <td>{badge(s['registry'])}</td>
              <td>{badge(s['review_gate'])}</td>
              <td>{badge(s['ethics_bias'])}</td>
              <td>{badge(s['capa_audit'])}</td>
            </tr>
            """
        )

    findings_rows_html = []
    gate_labels = {
        "registry": "STARR Inventory",
        "review_gate": "Review Board Gate",
        "ethics_bias": "Ethics & Bias (AIA)",
        "capa_audit": "ISO 42001 CAPA",
    }
    for f in all_findings:
        findings_rows_html.append(
            f"""
            <tr data-gate="{html.escape(f['gate'])}">
              <td><span class="pill">{html.escape(gate_labels.get(f['gate'], f['gate']))}</span></td>
              <td><code>{html.escape(f['system_id'])}</code></td>
              <td>{badge(f['status'])}</td>
              <td>{html.escape(f['message'])}</td>
            </tr>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Enterprise AI Governance & Policy-as-Code Dashboard</title>
  <style>
    :root {{
      --bg: #0f172a;
      --surface: #1e293b;
      --surface-2: #263348;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --pass-bg: rgba(16, 185, 129, 0.16);
      --pass-fg: #34d399;
      --fail-bg: rgba(239, 68, 68, 0.16);
      --fail-fg: #f87171;
      --warn-bg: rgba(245, 158, 11, 0.16);
      --warn-fg: #fbbf24;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
      padding: 2rem;
    }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.25rem;
      margin-bottom: 1.75rem;
      gap: 1rem;
    }}
    h1 {{ margin: 0; font-size: 1.65rem; letter-spacing: -0.02em; }}
    .subtitle {{ color: var(--muted); font-size: 0.92rem; margin-top: 0.25rem; }}
    .timestamp {{
      background: var(--surface);
      border: 1px solid var(--border);
      padding: 0.45rem 0.85rem;
      border-radius: 8px;
      font-size: 0.85rem;
      color: var(--accent);
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 1rem;
      margin-bottom: 1.75rem;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.15rem 1.25rem;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.05em; }}
    .kpi-value {{ font-size: 2rem; font-weight: 700; margin-top: 0.25rem; }}
    .kpi-sub {{ color: var(--muted); font-size: 0.82rem; margin-top: 0.2rem; }}
    .gate-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(270px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}
    .gate-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-left: 4px solid var(--accent);
      border-radius: 10px;
      padding: 1rem 1.15rem;
    }}
    .gate-card.card-warn {{ border-left-color: #f87171; }}
    .gate-card.card-ok {{ border-left-color: #34d399; }}
    .gate-title {{ font-weight: 600; font-size: 0.95rem; }}
    .gate-result {{ font-size: 1.15rem; font-weight: 700; color: var(--accent); margin: 0.35rem 0; }}
    .gate-fw {{ font-size: 0.8rem; color: var(--muted); }}
    .section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.25rem;
      margin-bottom: 1.75rem;
      overflow-x: auto;
    }}
    .section-head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 1rem;
      gap: 0.75rem;
    }}
    h2 {{ margin: 0; font-size: 1.15rem; }}
    .filters button {{
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 0.4rem 0.8rem;
      border-radius: 6px;
      cursor: pointer;
      font-size: 0.84rem;
      margin-left: 0.35rem;
    }}
    .filters button.active {{
      background: var(--accent);
      color: #0f172a;
      font-weight: 600;
      border-color: var(--accent);
    }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{ text-align: left; padding: 0.75rem 0.85rem; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; }}
    tr:last-child td {{ border-bottom: none; }}
    code {{ background: rgba(15, 23, 42, 0.7); padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.85rem; }}
    .badge {{
      display: inline-block;
      padding: 0.2rem 0.55rem;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-pass {{ background: var(--pass-bg); color: var(--pass-fg); }}
    .badge-fail {{ background: var(--fail-bg); color: var(--fail-fg); }}
    .badge-neutral {{ background: rgba(148, 163, 184, 0.16); color: var(--muted); }}
    .risk {{ font-size: 0.76rem; font-weight: 700; padding: 0.18rem 0.5rem; border-radius: 4px; }}
    .risk-high {{ background: var(--fail-bg); color: var(--fail-fg); }}
    .risk-mod {{ background: var(--warn-bg); color: var(--warn-fg); }}
    .risk-low {{ background: var(--pass-bg); color: var(--pass-fg); }}
    .pill {{
      display: inline-block;
      background: var(--surface-2);
      border: 1px solid var(--border);
      padding: 0.2rem 0.55rem;
      border-radius: 6px;
      font-size: 0.78rem;
      white-space: nowrap;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Enterprise AI Governance &amp; Policy-as-Code Dashboard</h1>
        <div class="subtitle">GTA AI Standards (PS-23-001, SS-25-001, GS-25-001, PS-08-005) &bull; NIST AI RMF &bull; ISO/IEC 42001</div>
      </div>
      <div class="timestamp">Last Conftest Run: {html.escape(timestamp)}</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Monitored AI Systems</div>
        <div class="kpi-value">{total_systems}</div>
        <div class="kpi-sub">Active across STARR &amp; intake queues</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">End-to-End Compliant</div>
        <div class="kpi-value" style="color: var(--pass-fg);">{fully_compliant} / {total_systems}</div>
        <div class="kpi-sub">Passed all 4 governance gates</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Policy Gates Active</div>
        <div class="kpi-value">4</div>
        <div class="kpi-sub">OPA Conftest / Rego v1</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Active Control Findings</div>
        <div class="kpi-value" style="color: var(--fail-fg);">{total_violations}</div>
        <div class="kpi-sub">Blocking production or CAPA closure</div>
      </div>
    </div>

    <div class="gate-grid">
      {''.join(gate_cards_html)}
    </div>

    <div class="section">
      <div class="section-head">
        <h2>Unified AI System Governance Matrix</h2>
        <div class="filters">
          <button class="active" onclick="filterMatrix('all', this)">All Systems ({total_systems})</button>
          <button onclick="filterMatrix('fail', this)">Action Required ({total_systems - fully_compliant})</button>
          <button onclick="filterMatrix('pass', this)">Fully Compliant ({fully_compliant})</button>
        </div>
      </div>
      <table id="matrixTable">
        <thead>
          <tr>
            <th>System ID</th>
            <th>System Name</th>
            <th>Lifecycle Stage</th>
            <th>Risk Tier</th>
            <th>1. STARR Inventory</th>
            <th>2. Review Board Gate</th>
            <th>3. Ethics &amp; Bias (AIA)</th>
            <th>4. ISO 42001 CAPA</th>
          </tr>
        </thead>
        <tbody>
          {''.join(matrix_rows_html)}
        </tbody>
      </table>
    </div>

    <div class="section">
      <div class="section-head">
        <h2>Active Control Violations &amp; Gate Blockers ({total_violations})</h2>
        <div class="filters">
          <button class="active" onclick="filterFindings('all', this)">All Gates</button>
          <button onclick="filterFindings('registry', this)">STARR Inventory</button>
          <button onclick="filterFindings('review_gate', this)">Review Board</button>
          <button onclick="filterFindings('ethics_bias', this)">Ethics &amp; Bias</button>
          <button onclick="filterFindings('capa_audit', this)">CAPA Audit</button>
        </div>
      </div>
      <table id="findingsTable">
        <thead>
          <tr>
            <th>Governance Gate</th>
            <th>System ID</th>
            <th>Decision</th>
            <th>Control Citation &amp; Finding</th>
          </tr>
        </thead>
        <tbody>
          {''.join(findings_rows_html)}
        </tbody>
      </table>
    </div>
  </div>

  <script>
    function filterMatrix(state, btn) {{
      btn.parentElement.querySelectorAll('button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('#matrixTable tbody tr').forEach(row => {{
        row.style.display = (state === 'all' || row.dataset.state === state) ? '' : 'none';
      }});
    }}
    function filterFindings(gate, btn) {{
      btn.parentElement.querySelectorAll('button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('#findingsTable tbody tr').forEach(row => {{
        row.style.display = (gate === 'all' || row.dataset.gate === gate) ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""


def main() -> None:
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# Executive AI Governance & Policy-as-Code Summary",
        "",
        f"**Run Timestamp:** `{timestamp}`  ",
        "**Engine:** Open Policy Agent (Conftest / Rego v1) + OSCAL Traceability  ",
        "**Interactive Dashboard:** [`dashboard/index.html`](../dashboard/index.html)",
        "",
        "| Governance Domain | Framework Alignment | Gate Result | Report Artifact |",
        "| :--- | :--- | :--- | :--- |",
    ]

    gate_summaries: list[dict[str, str]] = []
    parsed_tables: dict[str, list[dict[str, str]]] = {}

    for gate in GATES:
        script_path = Path(gate["script"])
        if not script_path.exists():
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

        report_path = Path(gate["report"])
        if proc.returncode not in (0, 1) and not report_path.exists():
            summary_line = f"Error (exit {proc.returncode})"

        if report_path.exists():
            parsed_tables[gate["key"]] = parse_markdown_table(report_path.read_text(encoding="utf-8"))
        else:
            parsed_tables[gate["key"]] = []

        gate_summaries.append(
            {
                "project": gate["project"],
                "frameworks": gate["frameworks"],
                "result": summary_line,
            }
        )

        lines.append(
            f"| {gate['project']} | {gate['frameworks']} | `{summary_line}` | [`{gate['report']}`](../{gate['report']}) |"
        )

    out_path = Path("reports/executive-governance-summary.md")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    dash_path = Path("dashboard/index.html")
    dash_path.parent.mkdir(parents=True, exist_ok=True)
    dash_path.write_text(build_html_dashboard(timestamp, gate_summaries, parsed_tables), encoding="utf-8")

    print(out_path.read_text(encoding="utf-8"))
    print(f"HTML Dashboard generated at: {dash_path}", file=sys.stderr)


if __name__ == "__main__":
    main()
