import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

DEFAULT_JSON_DIR = Path("policies/gta/json")
DEFAULT_REGO = Path("rego/testable_controls_check.rego")
DEFAULT_NS = "testable.controls"
CTRL_ID_PATTERN = re.compile(r"\b[A-Z][A-Z0-9]*(?:-[A-Z0-9]+){2,}\b")


def evaluate_conftest(files: list[Path], rego_path: Path, namespace: str) -> tuple[dict[str, set[str]], set[str]]:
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

    failed_controls_by_file: dict[str, set[str]] = {str(f.resolve()): set() for f in files}
    unmatched_file_failures: set[str] = set()

    if not proc.stdout.strip():
        return failed_controls_by_file, unmatched_file_failures

    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(f"Failed to parse Conftest JSON output: {exc}", file=sys.stderr)
        sys.exit(1)

    for entry in report:
        resolved_file = str(Path(entry.get("filename", "")).resolve())
        ctrl_set = failed_controls_by_file.setdefault(resolved_file, set())

        for bucket in ("failures", "warnings"):
            for item in entry.get(bucket, []):
                msg = item.get("msg", "")
                matches = CTRL_ID_PATTERN.findall(msg)
                if matches:
                    ctrl_set.update(matches)
                else:
                    unmatched_file_failures.add(resolved_file)

    return failed_controls_by_file, unmatched_file_failures


def build_markdown_table(files: list[Path], rego_path: Path, namespace: str) -> str:
    failed_controls_by_file, unmatched_file_failures = evaluate_conftest(files, rego_path, namespace)

    lines = [
        "| Policy Description | Control Name & Statement Extracted from .md | Control ID | Domain | Effective Date | Rego Status |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for path in files:
        resolved = str(path.resolve())
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)

        policy_desc = data.get("policy_title") or data.get("policy_id") or path.stem
        default_eff_date = data.get("effective_date", "")
        failed_ids = failed_controls_by_file.get(resolved, set())
        whole_file_failed = resolved in unmatched_file_failures

        for ctrl in data.get("controls", []):
            if not ctrl.get("testable"):
                continue
            ctrl_id = ctrl.get("control_id", "")
            stmt = str(ctrl.get("statement", "")).replace("|", "\\|").strip()
            domain = ctrl.get("domain", "")
            eff_date = ctrl.get("effective_date") or default_eff_date
            status = "FAIL" if (whole_file_failed or ctrl_id in failed_ids) else "PASS"

            lines.append(
                f"| `{policy_desc}` | {stmt} | `{ctrl_id}` | `{domain}` | `{eff_date}` | **{status}** |"
            )

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate post-Rego Markdown report for testable controls.")
    parser.add_argument("--json-dir", type=Path, default=DEFAULT_JSON_DIR)
    parser.add_argument("--rego", type=Path, default=DEFAULT_REGO)
    parser.add_argument("--namespace", default=DEFAULT_NS)
    parser.add_argument("--stamp", default="20261205T211105Z", help="Timestamp suffix to match")
    parser.add_argument("--out", type=Path, help="Optional output Markdown file path")
    args = parser.parse_args()

    pattern = f"*__*{args.stamp}.json"
    files = sorted(p for p in args.json_dir.glob(pattern) if not p.name.endswith("_NT.json"))
    if not files:
        print(f"No matching JSON files found for pattern '{pattern}' in {args.json_dir}.", file=sys.stderr)
        sys.exit(1)

    table = build_markdown_table(files, args.rego, args.namespace)
    print(table)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(table + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
