# GRC & AI Governance Portfolio

**Author:** Kanchan Hirlekar  
**Certifications:** ISO/IEC 27001 Lead Implementer, ISO/IEC 42001 Lead Implementer & Auditor, CompTIA Security+

## Overview
This repository contains redacted, sample governance artifacts demonstrating practical experience in Information Security Management Systems (ISMS) and Artificial Intelligence Management Systems (AIMS). The focus areas include IAM, Shadow AI detection, Supply Chain Risk, and banking security.

## 🚀 Live Project Demos
*   **[AI Detective: Culture & Fairness Audit Game](https://kan-1111.github.io/grc-ai-governance-portfolio/ai-bias-audit-game/index.html)** - A live, interactive prototype demonstrating ISO 42001 operational controls, PII scrubbing, and fairness metrics.

## Repository Structure

### 1. `iam-governance/`
Focuses on Identity and Access Management (Annex A 5.15, 8.2) with a specific lens on banking payment systems and Non-Human Identities (AI Agents).
*   `access-control-policy.md`: Audit plan for IAM and Shadow AI.
*   `audit-evidence-checklist.md`: Checklist used to gather evidence for IAM controls.

### 2. `iso-27001-isms/`
Artifacts demonstrating ISMS implementation and auditing capabilities.
*   `audit-plan.md`: 3-day internal audit schedule covering IT, HR, and Supply Chain.
*   `risk-treatment-and-soa.md`: Sample Statement of Applicability mapping risks to Annex A controls.
*   `corrective-action-plan.md`: Template for tracking nonconformities (Clause 10.2) to closure.

### 3. `iso-42001-audit/`
Artifacts demonstrating AI Governance and auditing (AIMS) aligned with NIST AI RMF and ISO 42001.
*   `audit-plan.md`: Audit schedule for AI systems, data provenance, and agentic workflows.
*   `findings-and-actions.md`: AI-specific findings (e.g., Prompt Injection, Shadow AI).
*   `board-summary.md`: Executive reporting on AI risk and strategic recommendations.

*   # Enterprise AI Governance & Policy-as-Code Portfolio

An executable Governance, Risk, and Compliance (GRC) engineering portfolio mapping **Georgia Technology Authority (GTA)** enterprise AI standards (`PS-23-001`, `PS-25-001`, `SS-25-001`, `GS-25-001`, `GS-23-001`, `PS-08-005`), **NIST AI RMF**, and **ISO/IEC 42001** into automated **Conftest / Rego v1** policy gates and **OSCAL** control artifacts.

## Portfolio Architecture

| Module | Purpose | Dataset | Rego Policy | Compliance Report |
| :--- | :--- | :--- | :--- | :--- |
| **1. Enterprise AI Review Board Gate** | Pre-pilot and pre-production intake approvals across Sponsor, InfoSec, Privacy (GCDPA), Procurement, and GTA/OIS Review Board | `governance/ai-intake-requests.json` | `rego/ai_review_gate.rego` | [`reports/ai-review-gate-report.md`](reports/ai-review-gate-report.md) |
| **2. Algorithmic Ethics, Bias & AIA Engine** | Enforces four-fifths fairness ratios (`>= 0.80`), Algorithmic Impact Assessments, explainability, and citizen recourse | `governance/ai-bias-assessments.json` | `rego/ai_ethics_bias_check.rego` | [`reports/ai-ethics-bias-report.md`](reports/ai-ethics-bias-report.md) |
| **3. Statewide AI Inventory & STARR Catalog** | Tracks agency AI lifecycle stages, STARR reporting (`SS-25-001-CTL-044`), approved models, PII controls, and HITL | `registry/ai-systems-registry.json` | `rego/ai_registry_check.rego` | [`reports/ai-registry-report.md`](reports/ai-registry-report.md) |
| **4. Continuous Audit & CAPA Trail** | Tracks ISO/IEC 42001 nonconformities, root-cause documentation, remediation SLAs, and independent closure verification | `governance/ai-capa-audit-trail.json` | `rego/ai_capa_audit_check.rego` | [`reports/ai-capa-audit-report.md`](reports/ai-capa-audit-report.md) |

## Quick Start (PowerShell)

```powershell
# Run all four Conftest policy gates and generate the executive summary
python scripts\run_all_governance_gates.py

## Disclaimer
All data in this repository is fictionalized and created for portfolio purposes. No client, employer, or confidential institutional data is included.
