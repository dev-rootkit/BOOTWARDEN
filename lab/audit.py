import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from binaries import RELEASE, ROOT
from compare import scan
from report_html import render


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_previous(path, pin):
    raw = path.read_bytes()
    if sha(raw) != pin.lower():
        raise ValueError("Previous scan digest mismatch")
    report = json.loads(raw)
    if not isinstance(report, dict) or report.get("schema") != 1 or "inspection" not in report:
        raise ValueError("Expected a scan created with --inspect")
    return report


def by_path(records):
    items = {record["path"].lower(): record for record in records}
    if len(items) != len(records):
        raise ValueError("Duplicate paths in report")
    return items


def index(report):
    findings = by_path(report["findings"])
    files = by_path(report["inspection"]["files"])
    for key, finding in findings.items():
        seen = finding["observed"]
        if seen and seen["sha256"] != files.get(key, {}).get("sha256"):
            raise ValueError("File and inspection digests disagree")
    return findings, files


def changed_sections(before, now):
    if not before or not now:
        return None
    left, right = before["sections"], now["sections"]
    differences = []
    for slot in range(max(len(left), len(right))):
        old = left[slot] if slot < len(left) else None
        new = right[slot] if slot < len(right) else None
        if old != new:
            differences.append({"slot": slot, "before": old, "after": new})
    return differences


def delta(previous, old, current, new):
    if not previous:
        return None
    old_digest, new_digest = old.get("sha256"), new.get("sha256")
    if old_digest and new_digest:
        return "SAME" if old_digest == new_digest else "CHANGED"
    if new_digest and previous["file_coverage"] == "complete":
        return "APPEARED"
    if old_digest and current["file_coverage"] == "complete":
        return "DISAPPEARED"
    if previous["file_coverage"] == current["file_coverage"] == "complete":
        return "ABSENT_BOTH"
    return "UNKNOWN"


def summarize(current, previous=None, lab_reference=False):
    findings, files = index(current)
    old_files = {}
    if previous is not None:
        expected_source = "lab-reference" if lab_reference else current["source"]
        if (previous["manifest_sha256"] != current["manifest_sha256"]
                or previous["source"] != expected_source
                or previous["inspection"]["certificate_sha256"] != current["inspection"]["certificate_sha256"]
                or previous["inspection"].get("sbat_minimums", {}) != current["inspection"].get("sbat_minimums", {})):
            raise ValueError("Previous scan has a different baseline, source, certificate or SBAT policy")
        _, old_files = index(previous)
    rows = []
    for key in sorted(findings.keys() | files.keys() | old_files.keys()):
        finding = findings.get(key, {})
        item = files.get(key, {})
        old = old_files.get(key, {})
        path = (finding or item or old)["path"]
        verdict = finding.get("verdict", "ABSENT" if current["file_coverage"] == "complete" else "UNKNOWN")
        image = item.get("image")
        transition = delta(previous, old, current, item)
        if verdict == "UNKNOWN" or item.get("status") == "UNKNOWN":
            status = "INCOMPLETE"
        elif verdict == "ABSENT":
            status = "CLEARED"
        elif verdict != "MATCH" or item.get("status") == "REVIEW":
            status = "REVIEW"
        else:
            status = "MATCH"
        rows.append({
            "path": path, "status": status, "verdict": verdict, "delta": transition,
            "previous_sha256": old.get("sha256"), "observed_sha256": item.get("sha256"),
            "expected_sha256": (finding.get("expected") or {}).get("sha256"),
            "verification": item.get("verification"), "warnings": (image or {}).get("warnings", []),
            "error": item.get("error"), "sections": changed_sections(old.get("image"), image),
            "sbat": (image or {}).get("sbat", []),
        })
    priority = {"INCOMPLETE": 0, "REVIEW": 1, "MATCH": 2, "CLEARED": 3}
    rows.sort(key=lambda row: priority[row["status"]])
    counts = {name: sum(row["status"] == name for row in rows) for name in priority}
    state = "REVIEW" if counts["REVIEW"] else "MATCH"
    if current["coverage"] != "complete" or counts["INCOMPLETE"]:
        state = "INCOMPLETE"
    return {"schema": 1, "status": state, "counts": counts, "rows": rows}


def save_audit(out, report, previous=None, previous_pin=None, lab_reference=False):
    if "inspection" not in report:
        raise ValueError(f"No inspection results. Check {out / 'scan.json'}")
    summary = summarize(report, previous, lab_reference)
    pin = sha((out / "scan.json").read_bytes())
    summary.update(scan_sha256=pin, previous_sha256=previous_pin,
                   previous_source=previous["source"] if previous else None,
                   previous_coverage=previous["coverage"] if previous else None,
                   previous_collected_at=previous["collected_at"] if previous else None,
                   baseline=report["baseline"], source=report["source"],
                   collected_at=report["collected_at"], errors=report["errors"])
    html = render(report, summary)
    with (out / "audit.json").open("x", encoding="utf-8") as file:
        json.dump(summary, file, indent=2)
        file.write("\n")
    with (out / "report.html").open("x", encoding="utf-8") as file:
        file.write(html)
    print("Audit", summary["status"], summary["counts"])
    print(out / "report.html")
    print(f"Scan SHA-256 {pin}")


def main():
    parser = argparse.ArgumentParser(description="Review an offline EFI snapshot against an approved inventory")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--collected-at", required=True)
    parser.add_argument("--cert", type=Path)
    parser.add_argument("--sbat-min", action="append", default=[], metavar="NAME=GENERATION")
    parser.add_argument("--previous", type=Path, help="Earlier scan.json from the same source")
    parser.add_argument("--previous-sha256")
    parser.add_argument("--reports", type=Path, default=ROOT / "lab/reports")
    args = parser.parse_args()
    if (args.previous is None) != (args.previous_sha256 is None):
        parser.error("--previous and --previous-sha256 must be used together")
    if args.reports.resolve().is_relative_to(args.root.resolve()):
        parser.error("Keep reports outside the input tree")
    if not RELEASE.is_file():
        raise SystemExit("Run cargo build --release --locked first.")
    previous = read_previous(args.previous, args.previous_sha256) if args.previous else None
    verification = ["--manifest-sha256", args.manifest_sha256, "--inspect"]
    if args.cert:
        verification.extend(["--cert", args.cert])
    for rule in args.sbat_min:
        verification.extend(["--sbat-min", rule])
    args.reports.mkdir(exist_ok=True, parents=True)
    out = Path(tempfile.mkdtemp(prefix="audit-", dir=args.reports))
    code, report = scan(RELEASE, args.root, args.manifest, verification, args.source,
                        args.collected_at, out / "scan.json")
    save_audit(out, report, previous, args.previous_sha256)
    return code


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Audit incomplete: {error}", file=sys.stderr)
        raise SystemExit(2) from error
