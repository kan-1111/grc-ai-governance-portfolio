import argparse
import json
from pathlib import Path
import re


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compile testable policy JSON for Rego from a policy .md file and an OSCAL JSON file."
    )
    parser.add_argument(
        "--policy-id",
        required=True,
        help="Policy identifier (e.g., PS-25-001, SS-23-002)",
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to policy .md file",
    )
    parser.add_argument(
        "--oscal",
        required=True,
        type=Path,
        help="Path to input OSCAL JSON file (catalog, profile, component-definition, or assessment-results)",
    )
    parser.add_argument(
        "--source-pdf",
        required=True,
        help="Source PDF filename recorded in output metadata",
    )
    parser.add_argument(
        "--effective-date",
        required=True,
        help="Effective date in YYYY-MM-DD format",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output policy JSON path for Rego (default: policies/gta/json/<POLICY_ID>.json)",
    )
    return parser.parse_args()


def extract_oscal_context(oscal_data: dict) -> dict:
    """Extract metadata and referenced control IDs from an OSCAL JSON document."""
    root_key = next(iter(oscal_data.keys()), "")
    doc = oscal_data.get(root_key, {}) if isinstance(oscal_data, dict) else {}
    metadata = doc.get("metadata", {}) if isinstance(doc, dict) else {}

    control_ids: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if key in {"id", "control-id"} and isinstance(val, str) and val.strip():
                    control_ids.append(val.strip())
                else:
                    walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    # Walk everything except metadata so metadata UUIDs aren't mistaken for control IDs
    body = {k: v for k, v in doc.items() if k != "metadata"} if isinstance(doc, dict) else {}
    walk(body)

    # Deduplicate while preserving order
    unique_ids = list(dict.fromkeys(control_ids))

    return {
        "oscal_model": root_key or "unknown",
        "oscal_title": metadata.get("title", ""),
        "oscal_version": metadata.get("oscal-version", ""),
        "oscal_control_ids": unique_ids,
    }


def extract_controls(text: str, policy_id: str, oscal_control_ids: list[str]) -> list[dict]:
    """Extract deterministic, testable controls from .md text and map across frameworks."""
    prefix = re.sub(r"[^A-Z0-9_-]+", "-", policy_id.upper()).strip("-") or "POLICY"
    controls: list[dict] = []
    seen_ids: set[str] = set()

    def add_control(ctrl: dict) -> None:
        if ctrl["control_id"] not in seen_ids:
            seen_ids.add(ctrl["control_id"])
            controls.append(ctrl)

    # 1. PII / PHI / regulated data prohibition without approval
    if re.search(r"\b(pii|phi|regulated data)\b", text, re.IGNORECASE) and re.search(
        r"\b(prohibit|shall not|must not|restrict|approval)\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-01",
                "testable": True,
                "modality": "prohibitive",
                "oscal_refs": oscal_control_ids,
                "assertion": {
                    "field": "pii_phi_regulated_data_prohibited_without_approval",
                    "operator": "equals",
                    "expected": True,
                },
                "framework_mappings": {
                    "iso_42001": ["Annex A.7.2", "Annex A.7.4", "Clause 6.1"],
                    "iso_27001": ["Annex A.5.12", "Annex A.8.12"],
                    "nist_ai_rmf": ["GOVERN 1.2", "MAP 3.5", "MANAGE 2.2"],
                    "nist_800_53": ["AC-4", "SC-28", "SI-12"],
                    "soc_2": ["CC6.1", "C1.1", "P3.1"],
                    "govramp": ["Moderate/High data protection baseline"],
                },
            }
        )

    # 2. Incident reporting SLA window (in hours)
    incident_match = re.search(
        r"(?:significant incidents|incident|report)[^\n.]{0,140}?(\d+)\s*hours?",
        text,
        re.IGNORECASE,
    )
    if incident_match:
        hours = int(incident_match.group(1))
        add_control(
            {
                "control_id": f"{prefix}-CTRL-02",
                "testable": True,
                "modality": "mandatory",
                "oscal_refs": oscal_control_ids,
                "assertion": {
                    "field": "incident_reporting_window_hours",
                    "operator": "less_than_or_equal",
                    "expected": hours,
                    "unit": "hours",
                },
                "framework_mappings": {
                    "iso_42001": ["Clause 10.2", "Annex A.6.2.6"],
                    "iso_27001": ["Annex A.5.24", "Annex A.5.26"],
                    "nist_ai_rmf": ["MANAGE 4.1", "MANAGE 4.2"],
                    "nist_800_53": ["IR-6"],
                    "soc_2": ["CC7.3", "CC7.4"],
                    "govramp": ["Incident reporting SLA alignment"],
                },
            }
        )

    # 3. Human review / oversight / validation requirement
    if re.search(
        r"\b(human review|human oversight|human-in-the-loop|reviewed and validated)\b",
        text,
        re.IGNORECASE,
    ):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-03",
                "testable": True,
                "modality": "mandatory",
                "oscal_refs": oscal_control_ids,
                "assertion": {
                    "field": "human_review_and_validation_required",
                    "operator": "equals",
                    "expected": True,
                },
                "framework_mappings": {
                    "iso_42001": ["Annex A.9.2", "Annex A.9.3", "Clause 8.2"],
                    "iso_27001": ["Annex A.5.1", "Annex A.8.9"],
                    "nist_ai_rmf": ["GOVERN 1.3", "MANAGE 2.1", "MEASURE 2.6"],
                    "nist_800_53": ["AC-6", "AU-6", "PM-9"],
                    "soc_2": ["CC5.2", "CC7.2"],
                    "govramp": ["Human-in-the-loop & operational oversight alignment"],
                },
            }
        )

    # 4. State-issued credentials / prohibition on unauthorized personal email
    if re.search(r"\bstate-issued credentials\b", text, re.IGNORECASE) and re.search(
        r"\bpersonal email addresses\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-04",
                "testable": True,
                "modality": "prohibitive",
                "oscal_refs": oscal_control_ids,
                "assertion": {
                    "field": "personal_email_prohibited_for_official_use",
                    "operator": "equals",
                    "expected": True,
                },
                "framework_mappings": {
                    "iso_42001": ["Annex A.6.2.2", "Annex A.9.2"],
                    "iso_27001": ["Annex A.5.16", "Annex A.5.17", "Annex A.8.5"],
                    "nist_ai_rmf": ["GOVERN 1.2", "MANAGE 2.2"],
                    "nist_800_53": ["AC-2", "IA-2", "IA-4"],
                    "soc_2": ["CC6.1", "CC6.2"],
                    "govramp": ["Identity & access control alignment"],
                },
            }
        )

    # 5. Annual audit cadence
    if re.search(r"\bannual audits?\b", text, re.IGNORECASE):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-05",
                "testable": True,
                "modality": "mandatory",
                "oscal_refs": oscal_control_ids,
                "assertion": {
                    "field": "audit_frequency_days",
                    "operator": "less_than_or_equal",
                    "expected": 365,
                    "unit": "days",
                },
                "framework_mappings": {
                    "iso_42001": ["Clause 9.2", "Clause 9.3", "Annex A.6.2.8"],
                    "iso_27001": ["Annex A.5.35", "Clause 9.2"],
                    "nist_ai_rmf": ["MEASURE 1.1", "MEASURE 2.5", "GOVERN 1.5"],
                    "nist_800_53": ["CA-2", "PM-14"],
                    "soc_2": ["CC4.1", "CC4.2"],
                    "govramp": ["Continuous/annual assessment & audit alignment"],
                },
            }
        )

    return controls


def main() -> None:
    args = parse_args()
    prefix = re.sub(r"[^A-Z0-9_-]+", "-", args.policy_id.upper()).strip("-") or "POLICY"
    output_path = args.output or Path(f"policies/gta/json/{prefix}.json")

    md_text = args.input.read_text(encoding="utf-8")
    oscal_data = json.loads(args.oscal.read_text(encoding="utf-8"))
    oscal_ctx = extract_oscal_context(oscal_data)

    controls = extract_controls(md_text, args.policy_id, oscal_ctx["oscal_control_ids"])
    if not controls:
        raise ValueError(f"No testable controls matched in {args.input}")

    payload = {
        "policy_id": prefix,
        "source_document": args.source_pdf,
        "source_markdown": str(args.input).replace("\\", "/"),
        "source_oscal": str(args.oscal).replace("\\", "/"),
        "effective_date": args.effective_date,
        "oscal_context": oscal_ctx,
        "controls": controls,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Compiled {len(controls)} controls from {args.input} + {args.oscal} -> {output_path}")


if __name__ == "__main__":
    main()
