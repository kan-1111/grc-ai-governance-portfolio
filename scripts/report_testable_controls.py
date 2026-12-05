import json
import re
import subprocess
import sys
from pathlib import Path

JSON_DIR = Path("policies/gta/json")
REGO_POLICY = Path("rego/testable_controls_check.rego")
NAMESPACE = "testable.controls"


def run_conftest(files: list[Path]) -> dict[str, set[str]]:
    """Return a map of {resolved_file_path: set_of_failed_control_ids}."""
    cmd = [
        "conftest",
        "test",
        *[str(f) for f in files],
        "-p",
        str(REGO_POLICY),
        "--namespace",
        NAMESPACE,
        "--output",
        "json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    failed_by_file: dict[str, set[str]] = {str(f.resolve()): set() for f in files}

    if not proc.stdout.strip():
        return failed_by_file

    results = json.loads(proc.stdout)
    for entry in results:
        filename = str(Path(entry.get("filename", "")).resolve())
        messages = [
            item.get("msg", "")
            for bucket in ("failures", "warnings")
            for item in entry.get(bucket, [])
        ]
        failed_ids = failed_by_file.setdefault(filename, set())
        for msg in messages:
            for match in re.findall(r"[A-Z]{2,4}-\d{2}-\d{3}-CTL-\d{3}", msg):
                failed_ids.add(match)

    return failed_by_file


def main() -> None:
    target_files = sorted(
        p for p in JSON_DIR.glob("*__*_20261205T211105Z.json") if not p.name.endswith("_NT.json")
    )
    if not target_files:
        print("No matching testable JSON files found.", file=sys.stderr)
        sys.exit(1)

    failed_by_file = run_conftest(target_files)

    print(
        "| Policy Description | Control Name & Statement Extracted from .md | Control ID | Domain | Effective Date | Rego Status |"
    )
    print("| :--- | :--- | :--- | :--- | :--- | :--- |")

    for path in target_files:
        data = json.loads(path.read_text(encoding="utf-8"))
        policy_desc = data.get("policy_title", data.get("policy_id", ""))
        failed_ids = failed_by_file.get(str(path.resolve()), set())

        for ctrl in data.get("controls", []):
            if not ctrl.get("testable"):
                continue
            ctrl_id = ctrl.get("control_id", "")
            stmt = ctrl.get("statement", "").replace("|", "\\|")
            domain = ctrl.get("domain", "")
            eff_date = ctrl.get("effective_date", data.get("effective_date", ""))
            status = "FAIL" if ctrl_id in failed_ids else "PASS"
            print(
                f"| `{policy_desc}` | {stmt} | `{ctrl_id}` | `{domain}` | `{eff_date}` | **{status}** |"
            )


if __name__ == "__main__":
    main()
