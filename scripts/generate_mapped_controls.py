import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import uuid


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Extract testable controls from a policy .md file and generate mapped controls + OSCAL JSON."
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to policy .md file (e.g., policies/gta/md/PS-25-001.md)",
    )
    parser.add_argument(
        "--source-pdf",
        required=True,
        help="Source PDF filename (e.g., Generative AI Responsible Use SS-25-001.pdf)",
    )
    parser.add_argument(
        "--effective-date",
        required=True,
        help="Effective date in YYYY-MM-DD format (e.g., 2025-07-01)",
    )
    parser.add_argument(
        "--controls-output",
        required=True,
        type=Path,
        help="Output path for testable controls JSON (e.g., policies/gta/json/PS-25-001_controls_mapped.json)",
    )
    parser.add_argument(
        "--oscal-output",
        type=Path,
        default=Path("oscal/catalogs/ps-25-001-catalog.json"),
        help="Output path for OSCAL catalog JSON (default: oscal/catalogs/ps-25-001-catalog.json)",
    )
    parser.add_argument(
        "--policy-title",
        default="Generative AI Responsible Use (PS-25-001)",
        help="Title used in OSCAL metadata",
    )
    return parser.parse_args()


def extract_controls(text: str) -> list[dict]:
    """Extract deterministic, testable controls from policy text and map across frameworks."""
    controls: list[dict] = []
    seen_ids: set[str] = set()

    def add_control(ctrl: dict) -> None:
        if ctrl["control_id"] not in seen_ids:
            seen_ids.add(ctrl["control_id"])
            controls.append(ctrl)

    # 1. PII / PHI / regulated data prohibition without GTA AI Office approval
    if re.search(r"\b(pii|phi|regulated data)\b", text, re.IGNORECASE) and re.search(
        r"\b(prohibit|shall not|must not|approval)\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": "PS-25-001-CTRL-01",
                "testable": True,
                "modality": "prohibitive",
                "assertion": {
                    "field": "pii_phi_regulated_data_prohibited_without_ai_office_approval",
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

    # 2. Significant incident reporting window (e.g., within 48 hours)
    incident_match = re.search(
        r"(?:significant incidents|report)[^\n.]{0,140}?(\d+)\s*hours?",
        text,
        re.IGNORECASE,
    )
    if incident_match:
        hours = int(incident_match.group(1))
        add_control(
            {
                "control_id": "PS-25-001-CTRL-02",
                "testable": True,
                "modality": "mandatory",
                "assertion": {
                    "field": "significant_incident_reporting_hours_to_gta_ai_office",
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

    # 3. Human review and validation before official use
    if re.search(r"\b(human review|human-in-the-loop|reviewed and validated)\b", text, re.IGNORECASE):
        add_control(
            {
                "control_id": "PS-25-001-CTRL-03",
                "testable": True,
                "modality": "mandatory",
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

    # 4. State-issued credentials required; personal email prohibited unless authorized
    if re.search(r"\bstate-issued credentials\b", text, re.IGNORECASE) and re.search(
        r"\bpersonal email addresses\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": "PS-25-001-CTRL-04",
                "testable": True,
                "modality": "prohibitive",
                "assertion": {
                    "field": "personal_email_prohibited_for_state_genai_use",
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

    # 5. Annual audit cadence for GenAI systems
    if re.search(r"\bannual audits\b", text, re.IGNORECASE):
        add_control(
            {
                "control_id": "PS-25-001-CTRL-05",
                "testable": True,
                "modality": "mandatory",
                "assertion": {
                    "field": "genai_audit_frequency_days",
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


def build_oscal_catalog(
    controls: list[dict],
    policy_title: str,
    source_pdf: str,
    effective_date: str,
) -> dict:
    """Create an OSCAL catalog JSON structure with metadata and mapped control properties."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    oscal_controls = []

    for ctrl in controls:
        props = [
            {"name": "modality", "value": ctrl["modality"]},
            {"name": "assertion-field", "value": ctrl["assertion"]["field"]},
            {"name": "assertion-operator", "value": ctrl["assertion"]["operator"]},
            {"name": "assertion-expected", "value": str(ctrl["assertion"]["expected"])},
        ]
        if "unit" in ctrl["assertion"]:
            props.append({"name": "assertion-unit", "value": ctrl["assertion"]["unit"]})

        for fw_name, refs in ctrl["framework_mappings"].items():
            for ref in refs:
                props.append(
                    {
                        "name": "framework-mapping",
                        "ns": f"https://example.org/frameworks/{fw_name}",
                        "value": ref,
                    }
                )

        oscal_controls.append(
            {
                "id": ctrl["control_id"],
                "title": f"{ctrl['control_id']} — {ctrl['assertion']['field']}",
                "props": props,
                "parts": [
                    {
                        "id": f"{ctrl['control_id']}-stmt",
                        "name": "statement",
                        "prose": (
                            f"Enforce {ctrl['modality']} rule on '{ctrl['assertion']['field']}' "
                            f"({ctrl['assertion']['operator']} {ctrl['assertion']['expected']})."
                        ),
                    }
                ],
            }
        )

    return {
        "catalog": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": policy_title,
                "last-modified": now_iso,
                "version": "1.0.0",
                "oscal-version": "1.1.2",
                "props": [
                    {"name": "source-document", "value": source_pdf},
                    {"name": "effective-date", "value": effective_date},
                ],
            },
            "controls": oscal_controls,
        }
    }


def main() -> None:
    args = parse_args()
    text = args.input.read_text(encoding="utf-8")
    controls = extract_controls(text)

    if not controls:
        raise ValueError(f"No testable controls matched in {args.input}")

    controls_payload = {
        "source_document": args.source_pdf,
        "effective_date": args.effective_date,
        "controls": controls,
    }

    args.controls_output.parent.mkdir(parents=True, exist_ok=True)
    args.controls_output.write_text(
        json.dumps(controls_payload, indent=2) + "\n", encoding="utf-8"
    )

    oscal_payload = build_oscal_catalog(
        controls=controls,
        policy_title=args.policy_title,
        source_pdf=args.source_pdf,
        effective_date=args.effective_date,
    )
    args.oscal_output.parent.mkdir(parents=True, exist_ok=True)
    args.oscal_output.write_text(
        json.dumps(oscal_payload, indent=2) + "\n", encoding="utf-8"
    )

    print(
        f"Generated {len(controls)} controls -> {args.controls_output} and OSCAL catalog -> {args.oscal_output}"
    )


if __name__ == "__main__":
    main()
