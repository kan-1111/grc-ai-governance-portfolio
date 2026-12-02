# Audit Plan: IAM Security & AI Agent Governance in Banking
**Standard(s):** ISO/IEC 27001:2022 (Annex A 5.15, 5.16, 5.17, 8.2, 8.5), ISO/IEC 42001:2023 (A.6.2.8, A.7.4)
**Scope:** Enterprise IAM (Okta/Entra ID), Payment Systems (SWIFT, Core Banking APIs), and AI Agent Integrations (Copilot, Custom LLM Agents, Shadow AI)
**Auditor:** Kanchan Hirlekar

---

## 1. Audit Focus: Multi-System IAM Architecture
In a banking IT firm, IAM is not a single system. The audit must trace identity lifecycles across multiple interconnected systems:
*   **HR System (Source of Truth):** Verify automated joiner-mover-leaver (JML) provisioning. Are terminated employees' API tokens and AI agent service accounts revoked immediately?
*   **Identity Provider (IdP - Entra ID/Okta):** Verify Conditional Access policies. Ensure legacy authentication is blocked, and MFA is enforced for all human administrators.
*   **Payment Gateways & Core APIs:** Audit privileged access. Who can authorize transactions? Ensure Segregation of Duties (SoD) is enforced (e.g., a developer cannot approve production payment code).
*   **Secrets Management (Vaults):** Check how API keys, database credentials, and **AI Agent tokens** are stored, rotated, and restricted.

## 2. Audit Focus: Shadow AI & Unauthorized AI Agents (ISO 42001 Aligned)
AI agents (like OpenClaw, local LLMs, or unapproved browser extensions) bypass traditional IAM because they often authenticate via personal OAuth tokens or unmonitored service accounts. 

### A. Detection & Inventory (Auditor Inquiry & Evidence)
*   **Endpoint Visibility:** Review EDR/MDM logs to identify unauthorized AI software (Ollama, local models, code-generation plugins) installed on developer laptops.
*   **Network & DNS Logs:** Trace outbound connections to known AI domains (e.g., `api.openai.com`, `api.anthropic.com`) that are not routed through the approved corporate AI proxy. 
*   **OAuth Consent Grants:** Audit Entra ID/Google Workspace for third-party app consents. Look for risky scopes (e.g., `Mail.ReadWrite`, `Files.ReadWrite.All`, `offline_access`) granted to unknown AI plugins.

### B. Key Risk Scenarios (Unauthorized AI Access)
1.  **The "Confused Deputy" Agent:** An employee uses an unapproved AI agent (Shadow AI) to summarize sensitive customer data. The agent uses the employee's OAuth token to pull data from Microsoft 365, violating data privacy controls.
2.  **Credential Leakage via Prompt Injection:** A custom, unauthorized AI agent is granted an API key to a core banking system. Attackers use prompt injection to trick the agent into exposing the API key or executing unauthorized funds transfers.
3.  **Privilege Creep via Non-Human Identities:** AI agents are spun up quickly with broad "service account" permissions, but are never decommissioned, creating dormant backdoors.

---

## 3. Audit Evidence Checklist (What to request from the Bank)
*   [ ] **IAM Access Matrix:** A documented mapping of roles (including AI agent roles) to entitlements.
*   [ ] **Access Review Records:** Proof that human and non-human identities (AI agents) were reviewed quarterly. Check for reviewers' rationale.
*   [ ] **OAuth App Inventory:** List of all third-party apps authorized in the IdP, with risk classifications.
*   [ ] **AI Log & Traceability:** For authorized AI agents, demonstrate that prompts, responses, and data access requests are logged (ISO 42001 A.6.2.8).
*   [ ] **Break-Glass/Emergency Accounts:** Verify the procedure for emergency IAM access, ensuring it is not accessible to AI agents.
*   [ ] **Shadow AI Discovery Report:** Evidence that the security team is actively scanning for unauthorized AI tools.

---

## 4. Findings & Corrective Actions Template (Sample)

| Finding ID | Category | Observation | ISO 27001 Ref | ISO 42001 Ref | Severity | Corrective Action |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **IAM-01** | Access Control | 15 developer accounts had active OAuth tokens for an unapproved AI coding assistant. | A.5.15, A.8.2 | A.6.2.8 | High | Revoke tokens; implement Conditional Access to block unapproved OAuth apps; issue approved enterprise Copilot licenses. |
| **IAM-02** | Identity Lifecycle | An AI Agent service account retained "Global Admin" privileges 90 days after its deployment was discontinued. | A.5.18 | A.7.4 | Critical | Apply least privilege (Global Reader); automate lifecycle management for non-human identities. |
| **IAM-03** | Monitoring | No alerting on anomalous spikes of data access by a specific API token, allowing a compromised AI agent to exfiltrate data silently. | A.8.16 | A.7.4 | High | Implement behavior-based anomaly detection for API traffic; document AI guardrails. |

---

## 5. Auditor Conclusion
The convergence of IAM and AI governance is the new frontier for banking security. Traditional IAM assumes a human sitting at a keyboard. AI agents operate at machine speed, and Shadow AI represents a massive gap in the Statement of Applicability (SoA). A mature ISMS/AIMS must treat **Non-Human Identities (NHIs)** and **Agentic AI** as first-class citizens in the access control policy, enforcing strict least privilege, continuous verification, and tamper-evident logging.
