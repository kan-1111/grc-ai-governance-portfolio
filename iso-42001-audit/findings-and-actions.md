# AI Governance Audit Findings

| Finding ID | Observation | Risk | ISO 42001 Ref | Severity | Recommendation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **AI-01** | Developers are pasting proprietary code into public LLM chat interfaces without enterprise data protection agreements. | Intellectual property leakage and data privacy violation. | A.7.4 | High | Block public LLM domains via firewall; mandate the use of enterprise-approved Copilot. |
| **AI-02** | An AI agent with access to the customer database has unrestricted API read/write permissions. | Agent hallucination or prompt injection could lead to mass data corruption or exfiltration. | A.6.2.8 | Critical | Apply least privilege to the agent's service account; restrict to read-only with human-in-the-loop approval for writes. |
| **AI-03** | No logging exists for the inputs/prompts fed into the internal HR AI assistant. | Inability to trace biased decisions or investigate data leakage. | A.6.2.7 | Medium | Implement centralized prompt/response logging with PII masking. |
