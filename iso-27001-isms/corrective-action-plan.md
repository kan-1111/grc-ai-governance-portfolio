# Corrective Action Plan (CAP)

| CAP ID | Finding Description | Root Cause Analysis | Corrective Action | Owner | Due Date | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **CAP-01** | 15 developer accounts had active OAuth tokens for an unapproved AI coding assistant (Shadow AI). | Lack of automated monitoring for third-party app consents; culture of bypassing IT. | Revoke tokens. Implement Conditional Access to block unapproved OAuth apps. Provision enterprise Copilot. | IT Security | 2026-12-15 | In Progress |
| **CAP-02** | No DLP controls inspecting outbound API traffic to cloud AI services. | Risk assessment failed to identify API-based data exfiltration as a vector. | Deploy API gateway DLP rules to block PII from leaving the network to known LLM endpoints. | Network Sec | 2027-01-10 | Open |
| **CAP-03** | 2 former employees retained active VPN access 3 days post-termination. | JML process relies on manual HR email; no automated link to Active Directory. | Automate HR-to-AD provisioning via SCIM. | HR / IT | 2026-12-01 | Closed |
