# IAM Audit Evidence Checklist

**Scope:** Identity and Access Management (Entra ID / Okta / AWS IAM)
**Objective:** Verify that access is granted based on the principle of least privilege and business need, and is revoked promptly.

## 1. Governance & Policy
- [ ] **Access Control Policy:** Signed by management and reviewed within the last 12 months.
- [ ] **Role Matrix:** Documented mapping of job titles to system roles (including non-human identities/AI agents).
- [ ] **Acceptable Use Policy (AUP):** Evidence that all staff have acknowledged the AUP regarding AI tool usage.

## 2. Identity Lifecycle (JML)
- [ ] **Joiner:** Evidence that access is requested via a ticket and approved by the line manager before provisioning.
- [ ] **Mover:** Evidence that role changes trigger access reviews and revocation of unnecessary old privileges (Privilege Creep check).
- [ ] **Leaver:** Evidence that HR termination records match active directory disabled accounts within 24 hours.

## 3. Authentication & Authorization
- [ ] **MFA Enforcement:** Export of Conditional Access policies proving MFA is required for all users and admins.
- [ ] **Privileged Access (PAM):** List of all Global Admins/Privileged accounts. Evidence of Just-In-Time (JIT) access or break-glass procedures.
- [ ] **Service Accounts:** Inventory of non-human identities (API keys, AI agents) and proof of automated credential rotation.

## 4. Access Reviews (User Access Recertification)
- [ ] **Quarterly Reviews:** Evidence that managers reviewed user access and certified it.
- [ ] **Reviewer Rationale:** Proof that reviewers provided justification for keeping high-risk access (e.g., SWIFT access, database admin).

## 5. AI Specific IAM Controls
- [ ] **OAuth Consent Grants:** Export of third-party app integrations. Proof that unapproved AI tools have been blocked.
- [ ] **Shadow AI Scanning:** Evidence that EDR/MDM tools are scanning endpoints for unauthorized local LLMs or AI plugins.
