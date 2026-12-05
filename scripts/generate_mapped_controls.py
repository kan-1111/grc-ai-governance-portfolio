#!/usr/bin/env python3
"""Deterministic policy control compiler for Markdown policies and OSCAL artifacts."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any


REQUIRED_FRAMEWORKS = (
    "iso_42001",
    "iso_27001",
    "nist_ai_rmf",
    "nist_800_53",
    "soc_2",
    "govramp",
)

DOMAIN_FRAMEWORK_MAPS: dict[str, dict[str, list[str]]] = {
    "access-control": {
        "iso_42001": ["A.6.2", "A.9.2"],
        "iso_27001": ["A.5.15", "A.5.18", "A.8.2"],
        "nist_ai_rmf": ["GOVERN-1.2", "MANAGE-2.4"],
        "nist_800_53": ["AC-2", "AC-3", "AC-6", "IA-2"],
        "soc_2": ["CC6.1", "CC6.2", "CC6.3"],
        "govramp": ["AC-2", "AC-6", "IA-2"],
    },
    "human-oversight": {
        "iso_42001": ["A.8.2", "A.9.3"],
        "iso_27001": ["A.5.1", "A.5.24"],
        "nist_ai_rmf": ["GOVERN-1.3", "MAP-2.3", "MANAGE-2.2"],
        "nist_800_53": ["AC-11", "AU-10", "IR-4"],
        "soc_2": ["CC5.2", "CC7.2"],
        "govramp": ["AC-11", "IR-4"],
    },
    "data-privacy-logging": {
        "iso_42001": ["A.7.2", "A.7.4", "A.10.2"],
        "iso_27001": ["A.5.33", "A.5.34", "A.8.12", "A.8.15"],
        "nist_ai_rmf": ["MAP-2.3", "MEASURE-2.6", "MANAGE-4.1"],
        "nist_800_53": ["AU-2", "AU-6", "AU-11", "SI-12"],
        "soc_2": ["CC7.2", "CC7.3", "P3.1"],
        "govramp": ["AU-2", "AU-6", "SI-12"],
    },
    "risk-testing-evaluation": {
        "iso_42001": ["A.6.1", "A.9.1", "A.9.4"],
        "iso_27001": ["A.5.7", "A.8.9", "A.8.29"],
        "nist_ai_rmf": ["MEASURE-2.5", "MEASURE-2.7", "MANAGE-1.3"],
        "nist_800_53": ["CA-2", "CA-7", "RA-5", "SA-11"],
        "soc_2": ["CC3.2", "CC4.1", "CC7.1"],
        "govramp": ["CA-2", "RA-5", "SA-11"],
    },
    "general-governance": {
        "iso_42001": ["A.4.1", "A.5.2", "A.5.3"],
        "iso_27001": ["A.5.1", "A.5.2", "A.5.36"],
        "nist_ai_rmf": ["GOVERN-1.1", "GOVERN-1.4", "GOVERN-4.1"],
        "nist_800_53": ["PM-9", "PL-2", "PS-1"],
        "soc_2": ["CC1.1", "CC1.2", "CC2.1"],
        "govramp": ["PM-9", "PL-2"],
    },
}

DOMAIN_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "access-control",
        "access control / IAM / RBAC / MFA / least privilege",
        re.compile(
            r"\b(mfa|multi-factor|rbac|role-based|least privilege|access control|authentication|authorization|entra|iam|credential\w*|permission\w*)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "human-oversight",
        "human oversight / HITL / approval / escalation",
        re.compile(
            r"\b(human[- ]in[- ]the[- ]loop|hitl|human oversight|approval|escalat\w*|override|sign[- ]?off|human review)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data-privacy-logging",
        "logging / audit trail / retention / PII / data protection",
        re.compile(
            r"\b(audit log\w*|logging|log retention|retention|pii|personally identifiable|sensitive data|redaction|anonymiz\w*|encryption|privacy)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "risk-testing-evaluation",
        "testing / evaluation / red-teaming / monitoring / incident response",
        re.compile(
            r"\b(red[- ]team\w*|adversarial|evaluation|benchmark\w*|drift|hallucination|bias|vulnerability|incident response|monitor\w*|test\w*|assess\w*)\b",
            re.IGNORECASE,
        ),
    ),
]

ENFORCEABLE_VERB_RE = re.compile(
    r"\b(must|shall|required|require|enforce\w*|prohibit\w*|verify|validate|log|audit|restrict\w*|approve|escalat\w*|monitor\w*|retain|redact|encrypt)\b",
    re.IGNORECASE,
)

THRESHOLD_RE = re.compile(
    r"(?<!\w)(\d+(?:\.\d+)?)\s*(%|percent|seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?|months?|years?)\b",
    re.IGNORECASE,
)

UNIT_NORMALIZATION: dict[str, str] = {
    "%": "percent",
    "percent": "percent",
    "s": "seconds",
    "sec": "seconds",
    "secs": "seconds",
    "second": "seconds",
    "seconds": "seconds",
    "m": "minutes",
    "min": "minutes",
    "mins": "minutes",
    "minute": "minutes",
    "minutes": "minutes",
    "h": "hours",
    "hr": "hours",
    "hrs": "hours",
    "hour": "hours",
    "hours": "hours",
    "d": "days",
    "day": "days",
    "days": "days",
    "w": "weeks",
    "week": "weeks",
    "weeks": "weeks",
    "mo": "months",
    "month": "months",
    "months": "months",
    "y": "years",
    "yr": "years",
    "yrs": "years",
    "year": "years",
    "years": "years",
}


def slugify(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return cleaned or "artifact"


def make_run_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def parse_frontmatter_and_body(raw_text: str, source_file: Path) -> tuple[dict[str, str], str]:
    text = raw_text.lstrip("\ufeff")
    metadata: dict[str, str] = {}
    body = text

    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            frontmatter_block, body = parts[1], parts[2]
            for line in frontmatter_block.splitlines():
                if ":" in line:
                    key, val = line.split(":", 1)
                    key_clean = key.strip().lower().replace("-", "_")
                    val_clean = val.strip().strip('"').strip("'")
                    if key_clean:
                        metadata[key_clean] = val_clean

    policy_id = metadata.get("policy_id") or metadata.get("id")
    if not policy_id:
        match = re.search(r"\b([A-Z]{2,6}-\d{2,4}(?:-[A-Z0-9]+)?)\b", text)
        if match:
            policy_id = match.group(1)
        else:
            policy_id = slugify(source_file.stem).upper()

    metadata["policy_id"] = policy_id
    metadata.setdefault("title", source_file.stem.replace("-", " ").replace("_", " ").title())
    return metadata, body


def load_json_strict(json_path: Path) -> dict[str, Any]:
    try:
        raw_text = json_path.read_text(encoding="utf-8-sig").strip()
    except OSError as exc:
        raise RuntimeError(f"Unable to read JSON file '{json_path}': {exc}") from exc

    if not raw_text:
        raise ValueError(f"JSON file is empty (0 bytes): '{json_path}'")

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Invalid JSON in '{json_path}' at line {exc.lineno} column {exc.colno}: {exc.msg}"
        ) from exc

    if not isinstance(parsed, dict):
        raise ValueError(f"Expected top-level JSON object in '{json_path}', got {type(parsed).__name__}")

    return parsed


def detect_oscal_model_and_context(data: dict[str, Any], oscal_path: Path) -> tuple[str, dict[str, Any]]:
    top_keys = set(data.keys())
    context: dict[str, Any] = {
        "oscal_file": oscal_path.as_posix(),
        "oscal_slug": slugify(oscal_path.stem),
    }

    for model_key, model_name in (
        ("catalog", "catalog"),
        ("profile", "profile"),
        ("system-security-plan", "ssp"),
        ("assessment-results", "assessment-results"),
    ):
        if model_key in top_keys:
            node = data[model_key] if isinstance(data[model_key], dict) else {}
            meta = node.get("metadata", {}) if isinstance(node.get("metadata"), dict) else {}
            context.update(
                {
                    "model": model_name,
                    "uuid": node.get("uuid"),
                    "title": meta.get("title"),
                    "version": meta.get("version"),
                }
            )
            return model_name, context

    context["model"] = "unknown"
    context["top_level_keys"] = sorted(top_keys)
    return "unknown", context


def extract_oscal_refs(data: Any, prefix: str = "") -> list[dict[str, str]]:
    refs: list[dict[str, str]] = []
    if isinstance(data, dict):
        for k, v in data.items():
            path = f"{prefix}.{k}" if prefix else k
            if k in {"id", "control-id", "statement-id", "uuid", "href"} and isinstance(v, (str, int, float)):
                refs.append({"field": path, "value": str(v)})
            refs.extend(extract_oscal_refs(v, path))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            path = f"{prefix}[{idx}]"
            refs.extend(extract_oscal_refs(item, path))
    return refs


def extract_policy_statements(body: str) -> list[tuple[str, bool]]:
    """Return (statement_text, is_explicit_bullet) for actual policy statements/bullets."""
    items: list[tuple[str, bool]] = []
    in_code_block = False

    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_code_block = not in_code_block
            continue
        if in_code_block or not stripped:
            continue
        if stripped.startswith("#") or re.fullmatch(r"[-*_]{3,}", stripped) or stripped.startswith("|"):
            continue
        if re.match(r"^[A-Za-z][A-Za-z0-9 _-]{1,25}:\s+\S+$", stripped) and not stripped.startswith(
            ("-", "*", "+")
        ):
            continue

        bullet_match = re.match(r"^(?:[-*+]|\d+\.)\s+(.+)$", stripped)
        is_bullet = bool(bullet_match)
        candidate = bullet_match.group(1) if bullet_match else stripped
        cleaned = re.sub(r"\*\*([^*]+)\*\*", r"\1", candidate)
        cleaned = re.sub(r"`([^`]+)`", r"\1", cleaned).strip()

        if len(cleaned) >= 15 and (" " in cleaned):
            items.append((cleaned, is_bullet))

    return items


def extract_assertion(statement: str) -> dict[str, Any] | None:
    match = THRESHOLD_RE.search(statement)
    if not match:
        return None

    raw_num, raw_unit = match.group(1), match.group(2).lower()
    expected: int | float = float(raw_num) if "." in raw_num else int(raw_num)
    unit = UNIT_NORMALIZATION.get(raw_unit, raw_unit)
    return {"expected": expected, "unit": unit}


def build_framework_map(domain: str) -> dict[str, list[str]]:
    base = DOMAIN_FRAMEWORK_MAPS.get(domain, DOMAIN_FRAMEWORK_MAPS["general-governance"])
    return {fw: list(base.get(fw, ["general-requirement"])) for fw in REQUIRED_FRAMEWORKS}


def classify_statement(statement: str, is_bullet: bool) -> dict[str, Any]:
    matched_domains: list[str] = []
    matched_reasons: list[str] = []

    for domain, reason, pattern in DOMAIN_PATTERNS:
        if pattern.search(statement):
            matched_domains.append(domain)
            matched_reasons.append(reason)

    primary_domain = matched_domains[0] if matched_domains else "general-governance"
    assertion = extract_assertion(statement)
    has_enforceable_verb = bool(ENFORCEABLE_VERB_RE.search(statement))
    has_domain_signal = bool(matched_domains)

    is_testable = (has_enforceable_verb and (has_domain_signal or is_bullet or assertion is not None)) or (
        assertion is not None and has_domain_signal
    )

    if is_testable:
        rationale = (
            f"Enforceable requirement in domain '{primary_domain}' "
            f"({'; '.join(matched_reasons) if matched_reasons else 'structured policy bullet'})."
        )
    else:
        rationale = (
            "Non-testable policy statement (descriptive, scoping, or non-verifiable prose; "
            "routed to _NT artifact for manual/policy review)."
        )

    return {
        "testable": is_testable,
        "domain": primary_domain,
        "domains": matched_domains or ["general-governance"],
        "assertion": assertion,
        "framework_mappings": build_framework_map(primary_domain),
        "evaluation_rationale": rationale,
    }


def compile_pair(
    md_path: Path,
    oscal_path: Path,
    oscal_data: dict[str, Any],
    oscal_model: str,
    oscal_context: dict[str, Any],
    oscal_refs: list[dict[str, str]],
    effective_date: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_md = md_path.read_text(encoding="utf-8-sig")
    meta, body = parse_frontmatter_and_body(raw_md, md_path)
    policy_id = meta["policy_id"]
    extracted = extract_policy_statements(body)

    testable_controls: list[dict[str, Any]] = []
    non_testable_items: list[dict[str, Any]] = []

    for idx, (stmt, is_bullet) in enumerate(extracted, start=1):
        info = classify_statement(stmt, is_bullet)
        if info["testable"]:
            testable_controls.append(
                {
                    "control_id": f"{policy_id}-CTL-{idx:03d}",
                    "statement": stmt,
                    "testable": True,
                    "domain": info["domain"],
                    "domains": info["domains"],
                    "assertion": info["assertion"],
                    "framework_mappings": info["framework_mappings"],
                    "evaluation_rationale": info["evaluation_rationale"],
                    "effective_date": effective_date,
                }
            )
        else:
            non_testable_items.append(
                {
                    "statement_id": f"{policy_id}-NT-{idx:03d}",
                    "statement": stmt,
                    "testable": False,
                    "domain": info["domain"],
                    "domains": info["domains"],
                    "assertion": info["assertion"],
                    "framework_mappings": info["framework_mappings"],
                    "rationale": info["evaluation_rationale"],
                    "effective_date": effective_date,
                }
            )

    base_meta = {
        "policy_id": policy_id,
        "policy_title": meta.get("title"),
        "source_markdown": md_path.as_posix(),
        "source_oscal": oscal_path.as_posix(),
        "oscal_model": oscal_model,
        "effective_date": effective_date,
        "oscal_context": oscal_context,
        "oscal_refs": oscal_refs[:250],
    }

    testable_payload = {
        **base_meta,
        "summary": {
            "total_extracted_statements": len(extracted),
            "testable_controls": len(testable_controls),
            "non_testable_statements": len(non_testable_items),
            "oscal_reference_count": len(oscal_refs),
        },
        "controls": testable_controls,
    }

    non_testable_payload = {
        **base_meta,
        "summary": {
            "total_extracted_statements": len(extracted),
            "testable_controls": len(testable_controls),
            "non_testable_statements": len(non_testable_items),
            "oscal_reference_count": len(oscal_refs),
        },
        "non_testable_controls": non_testable_items,
    }

    return testable_payload, non_testable_payload


def collect_files(target_path: Path, extensions: tuple[str, ...]) -> list[Path]:
    if not target_path.exists():
        raise FileNotFoundError(f"Required input path does not exist: '{target_path}'")
    if target_path.is_file():
        return [target_path]
    return sorted(
        p for p in target_path.rglob("*") if p.is_file() and p.suffix.lower() in extensions
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compile Markdown policies and OSCAL JSON files into testable and _NT control JSON records."
    )
    parser.add_argument(
        "--md-dir",
        type=Path,
        default=Path("policies/gta/md"),
        help="Directory or single Markdown policy file (default: policies/gta/md)",
    )
    parser.add_argument(
        "--oscal-dir",
        type=Path,
        default=Path("oscal"),
        help="Directory or single OSCAL JSON file (default: oscal)",
    )
    parser.add_argument(
        "--effective-date",
        type=str,
        default=date.today().isoformat(),
        help="Policy effective date in YYYY-MM-DD format",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("policies/gta/json"),
        help="Output directory for compiled JSON files (default: policies/gta/json)",
    )
    parser.add_argument(
        "--no-timestamp",
        action="store_true",
        help="Omit UTC timestamp suffix from output filenames",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    md_files = collect_files(args.md_dir, (".md", ".markdown"))
    oscal_files = collect_files(args.oscal_dir, (".json",))

    if not md_files:
        print(f"ERROR: No Markdown policy files found under '{args.md_dir}'.", file=sys.stderr)
        return 1

    if not oscal_files:
        print(f"ERROR: No OSCAL JSON files found under '{args.oscal_dir}'.", file=sys.stderr)
        return 1

    parsed_oscal: list[tuple[Path, dict[str, Any], str, dict[str, Any], list[dict[str, str]]]] = []
    for oscal_path in oscal_files:
        oscal_data = load_json_strict(oscal_path)
        oscal_model, oscal_context = detect_oscal_model_and_context(oscal_data, oscal_path)
        oscal_refs = extract_oscal_refs(oscal_data)
        parsed_oscal.append((oscal_path, oscal_data, oscal_model, oscal_context, oscal_refs))

    args.output_dir.mkdir(parents=True, exist_ok=True)
    run_stamp = None if args.no_timestamp else make_run_stamp()
    suffix_stamp = f"_{run_stamp}" if run_stamp else ""
    written_count = 0

    for md_path in md_files:
        meta, _ = parse_frontmatter_and_body(md_path.read_text(encoding="utf-8-sig"), md_path)
        policy_id = meta["policy_id"]

        for oscal_path, oscal_data, oscal_model, oscal_context, oscal_refs in parsed_oscal:
            oscal_slug = slugify(oscal_path.stem)
            testable_file = args.output_dir / f"{policy_id}__{oscal_slug}{suffix_stamp}.json"
            nt_file = args.output_dir / f"{policy_id}__{oscal_slug}{suffix_stamp}_NT.json"

            testable_payload, nt_payload = compile_pair(
                md_path=md_path,
                oscal_path=oscal_path,
                oscal_data=oscal_data,
                oscal_model=oscal_model,
                oscal_context=oscal_context,
                oscal_refs=oscal_refs,
                effective_date=args.effective_date,
            )

            testable_file.write_text(
                json.dumps(testable_payload, indent=2, sort_keys=False) + "\n",
                encoding="utf-8",
            )
            nt_file.write_text(
                json.dumps(nt_payload, indent=2, sort_keys=False) + "\n",
                encoding="utf-8",
            )
            written_count += 2
            print(
                f"Wrote {testable_file.as_posix()} ({len(testable_payload['controls'])} testable) "
                f"and {nt_file.as_posix()} ({len(nt_payload['non_testable_controls'])} non-testable)"
            )

    print(f"Compiled {written_count} JSON artifact(s) into '{args.output_dir.as_posix()}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
