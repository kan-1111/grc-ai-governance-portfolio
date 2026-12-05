<<<<<<< HEAD
import argparse
=======
﻿import argparse
>>>>>>> 32d0542 (Add deterministic policy control compiler script)
import json
from pathlib import Path
import re


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compile testable policy JSON files for Rego from .md file(s) and OSCAL JSON file(s)."
    )
    parser.add_argument(
        "--md-dir",
        type=Path,
        default=None,
        help="Directory containing .md policy files to process one after another",
    )
    parser.add_argument(
        "--md-recursive",
        action="store_true",
        help="Search subdirectories under --md-dir for *.md",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Single policy .md file path (alternative to --md-dir)",
    )
    parser.add_argument(
        "--policy-id",
        default=None,
        help="Policy ID when using --input (defaults to <input stem>)",
    )
    parser.add_argument(
        "--oscal",
        type=Path,
        default=None,
        help="Single OSCAL JSON file path",
    )
    parser.add_argument(
        "--oscal-dir",
        type=Path,
        default=None,
        help="Directory containing OSCAL JSON files to run across (e.g., oscal)",
    )
    parser.add_argument(
        "--oscal-recursive",
        action="store_true",
        default=True,
        help="Search subdirectories under --oscal-dir for *.json (default: True)",
    )
    parser.add_argument(
        "--source-pdf",
        default=None,
        help="Source PDF name (defaults to <stem>.pdf)",
    )
    parser.add_argument(
        "--effective-date",
        required=True,
        help="Effective date in YYYY-MM-DD format",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("policies/gta/json"),
        help="Destination directory for generated .json files (default: policies/gta/json)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Exact output .json path when running a single .md against a single OSCAL file",
    )
    return parser.parse_args()


def normalize_id(raw_id: str) -> str:
    cleaned = re.sub(r"[^A-Z0-9_-]+", "-", raw_id.upper()).strip("-")
    return cleaned or "POLICY"


def slugify_stem(raw_stem: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", raw_stem.lower()).strip("-")
    return slug or "oscal-doc"


def extract_oscal_context(oscal_data: dict) -> dict:
    """Extract metadata and relevant IDs across OSCAL catalog, profile, SSP, and assessment-results."""
    root_key = next(iter(oscal_data.keys()), "") if isinstance(oscal_data, dict) else ""
    doc = oscal_data.get(root_key, {}) if isinstance(oscal_data, dict) else {}
    metadata = doc.get("metadata", {}) if isinstance(doc, dict) else {}

    target_keys = {"id", "control-id", "finding-id", "observation-id", "risk-id"}
    collected_ids: list[str] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if key in target_keys and isinstance(val, str) and val.strip():
                    collected_ids.append(val.strip())
                else:
                    walk(val)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    body = {k: v for k, v in doc.items() if k != "metadata"} if isinstance(doc, dict) else {}
    walk(body)

    return {
        "oscal_model": root_key or "unknown",
        "oscal_title": metadata.get("title", ""),
        "oscal_version": metadata.get("oscal-version", ""),
        "oscal_referenced_ids": list(dict.fromkeys(collected_ids)),
    }


def extract_controls(text: str, policy_id: str, oscal_ids: list[str]) -> list[dict]:
    """Extract deterministic, testable controls from .md text and map across frameworks."""
    prefix = normalize_id(policy_id)
    controls: list[dict] = []
    seen_ids: set[str] = set()

    def add_control(ctrl: dict) -> None:
        if ctrl["control_id"] not in seen_ids:
            seen_ids.add(ctrl["control_id"])
            controls.append(ctrl)

    if re.search(r"\b(pii|phi|regulated data)\b", text, re.IGNORECASE) and re.search(
        r"\b(prohibit|shall not|must not|restrict|approval)\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-01",
                "testable": True,
                "modality": "prohibitive",
                "oscal_refs": oscal_ids,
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
                "oscal_refs": oscal_ids,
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
                "oscal_refs": oscal_ids,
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

    if re.search(r"\bstate-issued credentials\b", text, re.IGNORECASE) and re.search(
        r"\bpersonal email addresses\b", text, re.IGNORECASE
    ):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-04",
                "testable": True,
                "modality": "prohibitive",
                "oscal_refs": oscal_ids,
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

    if re.search(r"\bannual audits?\b", text, re.IGNORECASE):
        add_control(
            {
                "control_id": f"{prefix}-CTRL-05",
                "testable": True,
                "modality": "mandatory",
                "oscal_refs": oscal_ids,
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


def discover_files(directory: Path, pattern: str, recursive: bool) -> list[Path]:
    if not directory.is_dir():
        raise FileNotFoundError(f"Directory not found: {directory}")
    glob_pattern = f"**/{pattern}" if recursive else pattern
    return sorted(p for p in directory.glob(glob_pattern) if p.is_file())


def main() -> None:
    args = parse_args()

    if bool(args.md_dir) == bool(args.input):
        raise ValueError("Provide either --md-dir or --input, not both.")
    if bool(args.oscal_dir) == bool(args.oscal):
        raise ValueError("Provide either --oscal-dir or --oscal, not both.")

    md_files = discover_files(args.md_dir, "*.md", args.md_recursive) if args.md_dir else [args.input]
    oscal_files = (
        discover_files(args.oscal_dir, "*.json", args.oscal_recursive)
        if args.oscal_dir
        else [args.oscal]
    )

    if not md_files:
        raise ValueError(f"No .md files found in {args.md_dir}")
    if not oscal_files:
        raise ValueError(f"No .json OSCAL files found in {args.oscal_dir}")

    total_runs = len(md_files) * len(oscal_files)
    if args.output and total_runs > 1:
        raise ValueError("--output can only be used when running a single .md against a single OSCAL file.")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    run_idx = 0

    for oscal_path in oscal_files:
        if not oscal_path.is_file():
            raise FileNotFoundError(f"OSCAL file not found: {oscal_path}")
        oscal_data = json.loads(oscal_path.read_text(encoding="utf-8"))
        oscal_ctx = extract_oscal_context(oscal_data)
        oscal_slug = slugify_stem(oscal_path.stem)

        for md_path in md_files:
            run_idx += 1
            if not md_path.is_file():
                raise FileNotFoundError(f"Markdown file not found: {md_path}")

            policy_id = normalize_id(
                args.policy_id if (args.input and args.policy_id) else md_path.stem
            )
            source_pdf = args.source_pdf or f"{md_path.stem}.pdf"

            if args.output:
                out_file = args.output
            elif len(oscal_files) == 1:
                out_file = args.output_dir / f"{policy_id}.json"
            else:
                out_file = args.output_dir / f"{policy_id}__{oscal_slug}.json"

            md_text = md_path.read_text(encoding="utf-8")
            controls = extract_controls(md_text, policy_id, oscal_ctx["oscal_referenced_ids"])
            if not controls:
                raise ValueError(f"No testable controls matched in {md_path}")

            payload = {
                "policy_id": policy_id,
                "source_document": source_pdf,
                "source_markdown": str(md_path).replace("\\", "/"),
                "source_oscal": str(oscal_path).replace("\\", "/"),
                "effective_date": args.effective_date,
                "oscal_context": oscal_ctx,
                "controls": controls,
            }

            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            print(f"[{run_idx}/{total_runs}] {md_path.name} + {oscal_path.name} -> {out_file}")


if __name__ == "__main__":
    main()
