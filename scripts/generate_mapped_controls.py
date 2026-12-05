#!/usr/bin/env python3
"""Deterministic policy control compiler for Markdown policies and OSCAL artifacts."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any


FRAMEWORK_MAPPINGS: dict[str, list[str]] = {
    "access-control": [
        "ISO/IEC 27001 A.5.15 / A.5.18",
        "ISO/IEC 42001 A.6.2 / A.9.2",
        "NIST AI RMF GOVERN-1.2 / MANAGE-2.4",
        "NIST SP 800-53 AC-2 / AC-6",
        "SOC 2 CC6.1 / CC6.2",
        "GovRAMP Moderate AC",
    ],
    "human-oversight": [
        "ISO/IEC 42001 A.8.2 / A.9.3",
        "ISO/IEC 27001 A.5.1",
        "NIST AI RMF GOVERN-1.3 / MAP-2.3 / MANAGE-2.2",
        "NIST SP 800-53 AC-11 / AU-10",
        "SOC 2 CC5.2 / CC7.2",
        "GovRAMP Moderate CA / AU",
    ],
    "data-privacy-logging": [
        "ISO/IEC 27001 A.5.33 / A.5.34 / A.8.15",
        "ISO/IEC 42001 A.7.2 / A.7.4 / A.10.2",
        "NIST AI RMF MAP-2.3 / MEASURE-2.6 / MANAGE-4.1",
        "NIST SP 800-53 AU-2 / AU-6 / SI-12",
        "SOC 2 CC7.2 / CC7.3 / P3.1",
        "GovRAMP Moderate AU / SI",
    ],
    "risk-testing-evaluation": [
        "ISO/IEC 42001 A.6.1 / A.9.1 / A.9.4",
        "ISO/IEC 27001 A.5.7 / A.8.29",
        "NIST AI RMF MEASURE-2.5 / MEASURE-2.7 / MANAGE-1.3",
        "NIST SP 800-53 CA-2 / RA-5 / SA-11",
        "SOC 2 CC4.1 / CC7.1",
        "GovRAMP Moderate CA / RA",
    ],
    "general-governance": [
        "ISO/IEC 42001 A.4.1 / A.5.2",
        "ISO/IEC 27001 A.5.1 / A.5.36",
        "NIST AI RMF GOVERN-1.1 / GOVERN-4.1",
        "NIST SP 800-53 PM-9 / PL-2",
        "SOC 2 CC1.1 / CC2.1",
        "GovRAMP Moderate PM",
    ],
}

TESTABLE_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "access-control",
        "MFA / RBAC / least privilege / authentication enforcement",
        re.compile(
            r"\b(mfa|multi-factor|rbac|role-based|least privilege|access control|authentication|authorization|entra|iam)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "human-oversight",
        "Human-in-the-loop / approval gate / override / escalation",
        re.compile(
            r"\b(human[- ]in[- ]the[- ]loop|hitl|human oversight|approval|escalat\w*|override|sign[- ]?off|review before)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "data-privacy-logging",
        "Audit logging / retention / PII / sensitive data protection",
        re.compile(
            r"\b(audit log\w*|logging|log retention|pii|personally identifiable|sensitive data|redaction|anonymiz\w*|encryption)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "risk-testing-evaluation",
        "Red-teaming / evaluation / drift / bias / incident testing",
        re.compile(
            r"\b(red[- ]team\w*|adversarial|evaluation|benchmark\w*|drift|hallucination|bias|vulnerability|incident response|test\w*)\b",
            re.IGNORECASE,
        ),
    ),
]


def slugify(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower()).strip("-")
    return cleaned or "artifact"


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

    if "catalog" in top_keys:
        cat = data["catalog"] if isinstance(data["catalog"], dict) else {}
        meta = cat.get("metadata", {}) if isinstance(cat.get("metadata"), dict) else {}
        context.update(
            {
                "model": "catalog",
                "uuid": cat.get("uuid"),
                "title": meta.get("title"),
                "version": meta.get("version"),
            }
        )
        return "catalog", context

    if "profile" in top_keys:
        prof = data["profile"] if isinstance(data["profile"], dict) else {}
        meta = prof.get("metadata", {}) if isinstance(prof.get("metadata"), dict) else {}
        imports = prof.get("imports", []) if isinstance(prof.get("imports"), list) else []
        hrefs = [imp.get("href") for imp in imports if isinstance(imp, dict) and imp.get("href")]
        context.update(
            {
                "model": "profile",
                "uuid": prof.get("uuid"),
                "title": meta.get("title"),
                "version": meta.get("version"),
                "import_hrefs": hrefs,
            }
        )
        return "profile", context

    if "system-security-plan" in top_keys:
        ssp = data["system-security-plan"] if isinstance(data["system-security-plan"], dict) else {}
        meta = ssp.get("metadata", {}) if isinstance(ssp.get("metadata"), dict) else {}
        sys_id = ssp.get("system-characteristics", {}) if isinstance(ssp.get("system-characteristics"), dict) else {}
        context.update(
            {
                "model": "ssp",
                "uuid": ssp.get("uuid"),
                "title": meta.get("title"),
                "version": meta.get("version"),
                "system_name": sys_id.get("system-name"),
            }
        )
        return "ssp", context

    if "assessment-results" in top_keys:
        ar = data["assessment-results"] if isinstance(data["assessment-results"], dict) else {}
        meta = ar.get("metadata", {}) if isinstance(ar.get("metadata"), dict) else {}
        results = ar.get("results", []) if isinstance(ar.get("results"), list) else []
        result_titles = [
            r.get("title") for r in results if isinstance(r, dict) and r.get("title")
        ]
        context.update(
            {
                "model": "assessment-results",
                "uuid": ar.get("uuid"),
                "title": meta.get("title"),
                "version": meta.get("version"),
                "result_titles": result_titles,
            }
        )
        return "assessment-results", context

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


def extract_statements(body: str) -> list[str]:
    statements: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("```") or line.startswith("|"):
            continue
        cleaned = re.sub(r"^([-*+]|\d+\.)\s+", "", line)
        cleaned = re.sub(r"\*\*([^*]+)\*\*", r"\1", cleaned).strip()
        if len(cleaned) >= 12:
            statements.append(cleaned)
    return statements


def evaluate_statement(statement: str) -> tuple[bool, str, list[str], list[str]]:
    matched_categories: list[str] = []
    matched_reasons: list[str] = []

    for category, reason, pattern in TESTABLE_PATTERNS:
        if pattern.search(statement):
            matched_categories.append(category)
            matched_reasons.append(reason)

    primary_category = matched_categories[0] if matched_categories else "general-governance"
    is_testable = bool(matched_categories) and bool(
        re.search(
            r"\b(must|shall|required|require|enforce\w*|prohibit\w*|verify|validate|log|audit|restrict\w*|review|approve)\b",
            statement,
            re.IGNORECASE,
        )
    )

    frameworks = FRAMEWORK_MAPPINGS.get(primary_category, FRAMEWORK_MAPPINGS["general-governance"])
    rationale = (
        f"Matched heuristic signals ({'; '.join(matched_reasons)}) and mandatory requirement verb."
        if is_testable
        else "Informational or non-automatable prose; no mandatory testable control trigger matched."
    )
    return is_testable, rationale, matched_categories, frameworks


def compile_pair(
    md_path: Path,
    oscal_path: Path,
    oscal_data: dict[str, Any],
    oscal_model: str,
    oscal_context: dict[str, Any],
    oscal_refs: list[dict[str, str]],
    effective_date: str,
) -> dict[str, Any]:
    raw_md = md_path.read_text(encoding="utf-8-sig")
    meta, body = parse_frontmatter_and_body(raw_md, md_path)
    policy_id = meta["policy_id"]
    statements = extract_statements(body)

    controls: list[dict[str, Any]] = []
    for idx, stmt in enumerate(statements, start=1):
        is_testable, rationale, categories, frameworks = evaluate_statement(stmt)
        controls.append(
            {
                "control_id": f"{policy_id}-CTL-{idx:03d}",
                "statement": stmt,
                "testable": is_testable,
                "evaluation_rationale": rationale,
                "domains": categories or ["general-governance"],
                "framework_mappings": frameworks,
                "effective_date": effective_date,
            }
        )

    testable_count = sum(1 for c in controls if c["testable"])

    return {
        "policy_id": policy_id,
        "policy_title": meta.get("title"),
        "source_markdown": md_path.as_posix(),
        "source_oscal": oscal_path.as_posix(),
        "oscal_model": oscal_model,
        "effective_date": effective_date,
        "summary": {
            "total_statements": len(controls),
            "testable_controls": testable_count,
            "non_testable_statements": len(controls) - testable_count,
            "oscal_reference_count": len(oscal_refs),
        },
        "oscal_context": oscal_context,
        "oscal_refs": oscal_refs[:250],
        "controls": controls,
        "oscal_top_level_keys": sorted(oscal_data.keys()),
    }


def collect_files(target_path: Path, extensions: tuple[str, ...]) -> list[Path]:
    if not target_path.exists():
        raise FileNotFoundError(f"Required input path does not exist: '{target_path}'")
    if target_path.is_file():
        return [target_path]
    files = sorted(
        p for p in target_path.rglob("*") if p.is_file() and p.suffix.lower() in extensions
    )
    return files


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compile Markdown policies and OSCAL JSON files into flat control JSON records."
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
        help="Output directory for compiled flat JSON files (default: policies/gta/json)",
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
    written_count = 0

    for md_path in md_files:
        meta, _ = parse_frontmatter_and_body(md_path.read_text(encoding="utf-8-sig"), md_path)
        policy_id = meta["policy_id"]

        for oscal_path, oscal_data, oscal_model, oscal_context, oscal_refs in parsed_oscal:
            oscal_slug = slugify(oscal_path.stem)
            out_file = args.output_dir / f"{policy_id}__{oscal_slug}.json"
            payload = compile_pair(
                md_path=md_path,
                oscal_path=oscal_path,
                oscal_data=oscal_data,
                oscal_model=oscal_model,
                oscal_context=oscal_context,
                oscal_refs=oscal_refs,
                effective_date=args.effective_date,
            )
            out_file.write_text(
                json.dumps(payload, indent=2, sort_keys=False) + "\n",
                encoding="utf-8",
            )
            written_count += 1
            print(f"Wrote {out_file.as_posix()} ({len(payload['controls'])} statements)")

    print(f"Compiled {written_count} policy/OSCAL JSON artifact(s) into '{args.output_dir.as_posix()}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
