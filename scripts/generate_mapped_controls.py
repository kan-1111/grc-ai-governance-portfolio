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
        "--policy-id",
        required=True,
        help="Policy identifier prefix (e.g., PS-25-001, SS-23-002)",
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Path to extracted policy .md or .txt file",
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
        "--controls-output",
        type=Path,
        default=None,
        help="Output path for testable controls JSON (default: policies/gta/json/<POLICY_ID>_controls_mapped.json)",
    )
    parser.add_argument(
        "--oscal-output",
        type=Path,
        default=None,
        help="Output path for OSCAL catalog JSON (default: oscal/catalogs/<policy-id>-catalog.json)",
    )
    parser.add_argument(
        "--policy-title",
        default=None,
        help="Title used in OSCAL metadata (default: <POLICY_ID> Policy Controls)",
    )
    return parser.parse_args()


def extract_controls(text: str, policy_id: str) -> list[dict]:
    """Extract deterministic, testable controls from policy text and map across frameworks."""
    prefix = re.sub(r"[^A-Z0-9_-]+", "-", policy_id.upper()).strip("-") or "POLICY"
    controls: list[dict] = []
    seen_ids: set[str] = set()

    def add_control(ctrl: dict) -> None:
        if ctrl["control_id"] not in seen_ids:
            seen_ids.add(ctrl["control_id"])
            controls.append(ctrl)

    # 1. Restricted/prohibited PII, PHI, or regulated data without approval
    if re.search(r"\b(pii|phi|regulated data)\b", text, re.IGNORECASE) and re.search(
        r"\b(prohibit|shall not|must not|restrict|approval)\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-01",
                "testable": True,
                "modality": "prohibitive",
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

    # 4. Approved organizational credentials / prohibition on unauthorized personal accounts
    if re.search(r"\bstate-issued credentials\b", text, re.IGNORECASE) and re.search(
        r"\bpersonal email addresses\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-04",
                "testable": True,
                "modality": "prohibitive",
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
    slug = re.sub(r"[^a-z0-9-]+", "-", args.policy_id.lower()).strip("-") or "policy"
    prefix = re.sub(r"[^A-Z0-9_-]+", "-", args.policy_id.upper()).strip("-") or "POLICY"

    controls_out = args.controls_output or Path(f"policies/gta/json/{prefix}_controls_mapped.json")
    oscal_out = args.oscal_output or Path(f"oscal/catalogs/{slug}-catalog.json")
    policy_title = args.policy_title or f"{prefix} Policy Controls"

    text = args.input.read_text(encoding="utf-8")
    controls = extract_controls(text, args.policy_id)

    if not controls:
        raise ValueError(f"No testable controls matched in {args.input}")

    controls_payload = {
        "source_document": args.source_pdf,
        "effective_date": args.effective_date,
        "controls": controls,
    }

    controls_out.parent.mkdir(parents=True, exist_ok=True)
    controls_out.write_text(
        json.dumps(controls_payload, indent=2) + "\n", encoding="utf-8"
    )

    oscal_payload = build_oscal_catalog(
        controls=controls,
        policy_title=policy_title,
        source_pdf=args.source_pdf,
        effective_date=args.effective_date,
    )
    oscal_out.parent.mkdir(parents=True, exist_ok=True)
    oscal_out.write_text(
        json.dumps(oscal_payload, indent=2) + "\n", encoding="utf-8"
    )

    print(
        f"Generated {len(controls)} controls -> {controls_out} and OSCAL catalog -> {oscal_out}"
    )


if __name__ == "__main__":
    main()
