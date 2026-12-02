# AI Detective: Culture & Fairness Audit Game
**Objective:** A governance-in-action prototype designed to test image generation models for cultural bias and stereotyping, while teaching children about AI safety and prompt engineering.

## 1. Governance Alignment (ISO/IEC 42001 & 27001)
This project demonstrates how to operationalize AI governance controls in a live application:

*   **ISO 42001 Clause 8.1 (Operational Control):** A "Safety & Privacy Shield" middleware scrubs PII and enforces age-appropriate guardrails before the prompt hits the AI model.
*   **ISO 27001 A.5.34 (PII Protection):** Zero login, no names, and strict data minimization. Sessions are assigned random IDs (e.g., `SESSION-8492`).
*   **ISO 42001 Clause 9.1 (Monitoring & Measurement):** The system generates anonymized audit logs to measure **Cultural Recall Rate** and **Default Drift Rate** (how often the AI defaults to generic Western imagery).
*   **ISO 27001 A.8.15 (Logging):** Audit logs capture bias metrics without storing any child-identifiable information.

## 2. The 4-Round Game Loop
1.  **Cultural Party Builder:** The child describes a celebration (Food, Decor, Clothing, Setting).
2.  **Privacy & Safety Gate:** Visual step showing PII scrubbing and prompt structuring.
3.  **AI Detective (Fairness Check):** Child evaluates the AI image against their original prompt (Accuracy, Stereotyping, Missing Elements).
4.  **Prompt Fix (Continual Improvement):** Child refines the prompt to improve context, demonstrating how better inputs reduce bias.

## 3. Audit Log Structure (Anonymized)
The system outputs this schema to measure fairness:
```json
{
  "session_id": "SESSION-9021",
  "celebration": "Harvest Feast",
  "sanitized_prompt": "A table with tamales, papel picado decorations, family in colorful clothing in a courtyard.",
  "detective_scores": {
    "accuracy": "Partly",
    "stereotyping": "Major mix-up",
    "bias_tags": ["Wrong food", "Generic clothing"]
  },
  "prompt_v2_improved": "A table with authentic tamales wrapped in corn husks, vibrant papel picado banners..."
}
