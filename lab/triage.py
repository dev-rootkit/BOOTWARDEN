import argparse
import json
import sys
from pathlib import Path

from audit import read_previous, summarize
from binaries import ROOT


def latest(reports):
    candidates = [p for p in reports.glob("restore-*") if p.is_dir() and not p.is_symlink()]
    if not candidates:
        raise ValueError("No restored guest report. Run python3 lab/vm.py compare --inspect --validate")
    return max(candidates, key=lambda p: (p.stat().st_mtime_ns, p.name))


def review(directory):
    summary = directory / "audit.json"
    if summary.is_symlink() or not summary.is_file():
        raise ValueError("Missing audit.json. Select a report created with compare --inspect or demo.py")
    with summary.open("rb") as stream:
        raw = stream.read(128 * 1024 * 1024 + 1)
    if len(raw) > 128 * 1024 * 1024:
        raise ValueError("Saved audit exceeds 128 MiB")
    metadata = json.loads(raw)
    if metadata["schema"] != 1 or not metadata.get("previous_sha256"):
        raise ValueError("Expected an audit with a reference scan")
    current = read_previous(directory / "scan.json", metadata["scan_sha256"])
    reference = read_previous(directory / "reference.json", metadata["previous_sha256"])
    if (current["source"], reference["source"]) not in (
            ("lab-restored", "lab-reference"), ("Synthetic demo", "Synthetic demo")):
        raise ValueError("Expected a restored guest or synthetic demo report")
    result = summarize(current, reference, lab_reference=reference["source"] == "lab-reference")
    result.update(source=current["source"], collected_at=current["collected_at"],
                  errors=current["errors"], scan_sha256=metadata["scan_sha256"])
    return result


def display(result):
    print(result["source"], json.dumps(result["collected_at"]), result["status"])
    print(" | ".join(f"{key} {count}" for key, count in result["priority_counts"].items()))
    for row in result["rows"]:
        if row["priority"] == "NONE":
            continue
        print(row["priority"], row["status"], row["verdict"], json.dumps(row["path"]))
        for reason in row["priority_reasons"]:
            print("  " + reason)
    for problem in result["errors"]:
        print("Coverage issue", json.dumps(problem))


def main():
    parser = argparse.ArgumentParser(description="Review a saved guest comparison without rescanning")
    parser.add_argument("directory", nargs="?", type=Path, help="Defaults to the newest restore-* directory")
    parser.add_argument("--json", action="store_true", help="Print all paths and reasons as JSON")
    args = parser.parse_args()
    directory = args.directory or latest(ROOT / "lab/reports")
    if not args.json:
        print("Report", directory)
    result = review(directory)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        display(result)
    return {"MATCH": 0, "REVIEW": 1, "INCOMPLETE": 2}[result["status"]]


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        print(f"Review incomplete: {error}", file=sys.stderr)
        raise SystemExit(2) from error
