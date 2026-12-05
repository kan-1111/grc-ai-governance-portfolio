#!/usr/bin/env python3
"""Run Conftest against compiled testable policy JSONs and print a Markdown audit table."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_JSON_DIR = Path("policies/gta/json")
DEFAULT_REGO = Path("rego/testable_controls_check.rego")
DEFAULT_NAMESPACE = "testable.controls"
DEFAULT_STAMP = "20261205T211105Z"

# Matches control IDs such as GS-23-001-CTL-012 or AI-AC-01
CTRL_ID_PATTERN = re.compile(r"\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+){1,}\b")


def find_target_files(json_dir: Path, stamp: str | None, include_all: bool) -> list[Path]:
    """Return sorted non-_NT JSON files matching the stamp or directory."""
    if not json_dir.exists():
        print(f"Error: JSON directory not found: {json_dir}", file=sys.stderr)
        sys.exit(1)

    if include_all:
        candidates = json_dir.glob("*.json")
    elif stamp:
        candidates = json_dir.glob(f"*__*{stamp}.json")
    else:
        candidates = json_dir.glob("*__*.json")

    files = sorted(p for p in candidates if p.is_file() and not p.name.endswith("_NT.json"))
    if not files:
        print(f"Error: No matching testable JSON files found in {json_dir}.", file=sys.stderr)
        sys.exit(1)
    return files


def evaluate_conftest(
    files: list[Path], rego_path: Path, namespace: str
) -> tuple[dict[str, set[str]], set[str]]:
    """Run conftest with JSON output and collect failed control IDs per file."""
    if shutil.which("conftest") is None:
        print("Error: 'conftest' was not found in PATH.", file=sys.stderr)
        sys.exit(1)

    if not rego_path.exists():
        print(f"Error: Rego policy file not found: {rego_path}", file=sys.stderr)
        sys.exit(1)

    cmd = [
        "conftest",
        "test",
        *[str(f) for f in files],
        "-p",
        str(rego_path),
        "--namespace",
        namespace,
        "--output",
        "json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)

    failed_by_file: dict[str, set[str]] = {str(f.resolve()): set() for f in files}
    whole_file_failed: set[str] = set()

    if not proc.stdout.strip():
        if proc.returncode not in (0, 1):
            err_msg = proc.stderr.strip() or "Unknown Conftest execution error"
            print(f"Error running conftest: {err_msg}", file=sys.stderr)
            sys.exit(proc.returncode or 1)
        return failed_by_file, whole_file_failed

    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(f"Error: Unable to parse Conftest JSON output: {exc}", file=sys.stderr)
        sys.exit(1)

    for entry in report:
        resolved = str(Path(entry.get("filename", "")).resolve())
        ctrl_set = failed_by_file.setdefault(resolved, set())

        for bucket in ("failures", "warnings"):
            for item in entry.get(bucket, []):
                msg = item.get("msg", "")
                matches = CTRL_ID_PATTERN.findall(msg)
                if matches:
                    ctrl_set.update(matches)
                else:
                    whole_file_failed.add(resolved)

    return failed_by_file, whole_file_failed


def format_statement(ctrl: dict) -> str:
    """Combine control name/title and extracted statement prose safely for Markdown."""
    name = str(ctrl.get("title") or ctrl.get("control_name") or "").strip()
    stmt = str(ctrl.get("statement") or ctrl.get("prose") or "").strip()

    if name and stmt and not stmt.lower().startswith(name.lower()):
        combined = f"{name}: {stmt}"
    else:
        combined = stmt or name

    return combined.replace("|", "\\|")


def build_report(
    files: list[Path],
    failed_by_file: dict[str, set[str]],
    whole_file_failed: set[str],
) -> tuple[str, int, int]:
    """Build the Markdown table and return (markdown_text, pass_count, fail_count)."""
    lines = [
        "| Policy Description | Control Name & Statement Extracted from .md | Control ID | Domain | Effective Date | Rego Status |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    pass_count = 0
    fail_count = 0

    for path in files:
        resolved = str(path.resolve())
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)

        policy_desc = str(
            data.get("policy_title")
            or data.get("policy_description")
            or data.get("policy_id")
            or path.stem
        ).strip()
        default_date = str(data.get("effective_date", "")).strip()
        failed_ids = failed_by_file.get(resolved, set())
        file_failed = resolved in whole_file_failed

        for ctrl in data.get("controls", []):
            if not ctrl.get("testable"):
                continue

            ctrl_id = str(ctrl.get("control_id", "")).strip()
            statement_col = format_statement(ctrl)
            domain = str(ctrl.get("domain", "")).strip()
            eff_date = str(ctrl.get("effective_date") or default_date).strip()

            is_fail = file_failed or (ctrl_id in failed_ids)
            status = "FAIL" if is_fail else "PASS"
            if is_fail:
                fail_count += 1
            else:
                pass_count += 1

            lines.append(
                f"| `{policy_desc}` | {statement_col} | `{ctrl_id}` | `{domain}` | `{eff_date}` | **{status}** |"
            )

    return "\n".join(lines), pass_count, fail_count


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Evaluate testable policy JSONs with Conftest and output a Markdown report."
    )
    parser.add_argument("--json-dir", type=Path, default=DEFAULT_JSON_DIR, help="Directory with compiled JSONs")
    parser.add_argument("--rego", type=Path, default=DEFAULT_REGO, help="Path to Rego policy file")
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE, help="Rego namespace to evaluate")
    parser.add_argument("--stamp", default=DEFAULT_STAMP, help="Timestamp suffix filter (e.g. 20261205T211105Z)")
    parser.add_argument("--all", action="store_true", help="Evaluate all non-_NT JSON files in --json-dir")
    parser.add_argument("--out", type=Path, help="Optional path to write the Markdown table")
    parser.add_argument(
        "--fail-on-violation",
        action="store_true",
        help="Exit with code 1 if any testable control fails Rego validation",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    files = find_target_files(args.json_dir, args.stamp, args.all)
    failed_by_file, whole_file_failed = evaluate_conftest(files, args.rego, args.namespace)
    markdown_table, pass_count, fail_count = build_report(files, failed_by_file, whole_file_failed)

    print(markdown_table)
    print(f"\nSummary: {pass_count} passed, {fail_count} failed", file=sys.stderr)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(markdown_table + "\n", encoding="utf-8")

    if args.fail_on_violation and fail_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
