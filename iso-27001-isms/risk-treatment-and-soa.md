# Statement of Applicability (SoA) - Sample Extract

| Annex A Control | Applicable? | Justification | Implementation Status | Evidence Reference |
| :--- | :--- | :--- | :--- | :--- |
| **A.5.15 Access Control** | Yes | Mandatory to protect payment gateway and customer PII from unauthorized access. | Implemented | IAM Policy v2.1, Entra ID logs |
| **A.5.19 Supplier Relationships** | Yes | High reliance on cloud providers (AWS/Azure) and payment processors. | Implemented | Vendor Risk Register |
| **A.8.1 User Endpoint Devices** | Yes | 80% of staff are remote; endpoint compromise could lead to credential theft. | Implemented | Intune Compliance Policies |
| **A.8.12 Data Leakage Prevention** | Yes | Risk of exfiltration of cardholder data or source code by malicious insiders or AI agents. | Partially Implemented | Gap: No DLP on API traffic |
| **A.8.28 Secure Coding** | Yes | Software developed in-house for core banking integration. | Implemented | SAST/DAST scan reports |
| **A.8.32 Change Management** | Yes | Unauthorized code changes could introduce vulnerabilities into production. | Implemented | Jira/ServiceNow change tickets |
| **A.7.4 Physical Security** | No | We are 100% cloud-hosted (Azure). Physical controls are inherited from Microsoft. | N/A | Azure SOC 2 Type II report |
