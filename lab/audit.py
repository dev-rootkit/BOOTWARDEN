import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from binaries import RELEASE, ROOT
from compare import run_scan, scan
from report_html import render, timeline


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_previous(path, pin):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular previous scan file")
    with path.open("rb") as file:
        raw = file.read(128 * 1024 * 1024 + 1)
    if len(raw) > 128 * 1024 * 1024:
        raise ValueError("Previous scan exceeds 128 MiB")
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


def prioritize(row):
    row["priority"] = "NONE"
    reasons = []
    row["priority_reasons"] = reasons
    if row["status"] in ("MATCH", "CLEARED"):
        return
    if "SBAT_BELOW_MINIMUM" in row["warnings"]:
        reasons.append("A component is below the requested SBAT generation.")
    if row["verdict"] in ("ADDED", "CHANGED"):
        if row["status"] == "INCOMPLETE":
            reasons.append("The file differs from the baseline and inspection is incomplete.")
        if row["verification"] in ("NOT_VERIFIED", "NO_PKCS7"):
            reasons.append("The file differs from the baseline and did not pass the certificate check.")
        if any(warning != "SBAT_BELOW_MINIMUM" for warning in row["warnings"]):
            reasons.append("The file differs from the baseline and has a PE warning.")
        if any(section and "X" in section["permissions"]
               for change in row["sections"] or [] for section in (change["before"], change["after"])):
            reasons.append("An executable section differs from the comparison scan.")
    if reasons:
        row["priority"] = "HIGH"
    elif row["status"] == "INCOMPLETE":
        row["priority"] = "GAP"
        reasons.append("Resolve the missing evidence and repeat the scan.")
    else:
        row["priority"] = "NORMAL"
        if row["verdict"] != "MATCH":
            reasons.append("Compare this file change with the approved update record.")
        else:
            reasons.append("Review the inspection result even though the file matches the baseline.")


def summarize(current, previous=None, lab_reference=False):
    findings, files = index(current)
    old_files = {}
    if previous is not None:
        expected_source = "lab-reference" if lab_reference else current["source"]
        if (previous["manifest_sha256"].lower() != current["manifest_sha256"].lower()
                or previous["source"] != expected_source
                or previous.get("approvals_sha256", "").lower() != current.get("approvals_sha256", "").lower()
                or previous.get("min_catalog_generation") != current.get("min_catalog_generation")
                or previous["inspection"]["certificate_sha256"] != current["inspection"]["certificate_sha256"]
                or previous["inspection"].get("sbat_minimums", {}) != current["inspection"].get("sbat_minimums", {})):
            raise ValueError("Previous scan has a different baseline, source or verification policy")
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
    for row in rows:
        prioritize(row)
    levels = ("HIGH", "GAP", "NORMAL", "NONE")
    rows.sort(key=lambda row: levels.index(row["priority"]))
    priorities = {level: sum(row["priority"] == level for row in rows) for level in levels}
    counts = {name: sum(row["status"] == name for row in rows)
              for name in ("INCOMPLETE", "REVIEW", "MATCH", "CLEARED")}
    state = "REVIEW" if counts["REVIEW"] else "MATCH"
    if current["coverage"] != "complete" or counts["INCOMPLETE"]:
        state = "INCOMPLETE"
    return {"schema": 1, "status": state, "counts": counts, "priority_counts": priorities, "rows": rows}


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
    print("Review priorities", summary["priority_counts"])
    print(out / "report.html")
    print(f"Scan SHA-256 {pin}")
    return summary


def observation(report):
    evidence = {k: v for k, v in report.items() if k not in ("scan_unix", "collected_at")}
    return sha(json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode())


def watch(args, verification, previous):
    folder = Path(tempfile.mkdtemp(prefix="watch-", dir=args.reports))
    log = folder / "events.jsonl"
    print(f"Session log {log}", flush=True)
    last = None
    prior_code = None
    changes = deque(maxlen=100)
    retained = 0
    pin = args.previous_sha256
    worst = 0
    number = 0
    with log.open("x", encoding="utf-8") as events:
        while args.runs is None or number < args.runs:
            number += 1
            collected = datetime.now(timezone.utc).isoformat()
            code, report, raw = run_scan(RELEASE, args.root, args.manifest, verification,
                                         args.source, collected)
            worst = max(worst, code)
            if "inspection" not in report:
                rejected = folder / f"rejected-{number}.json"
                rejected.write_bytes(raw)
                events.write(json.dumps({"number": number, "time": collected, "exit": 2,
                                         "event": "STOPPED", "report": rejected.name}) + "\n")
                raise ValueError(f"Scan rejected. Check {rejected}")
            key = observation(report)
            if key != last:
                out = folder / f"sample-{number:06d}"
                out.mkdir()
                (out / "scan.json").write_bytes(raw)
                try:
                    summary = save_audit(out, report, previous, pin)
                except (ValueError, KeyError, TypeError) as error:
                    events.write(json.dumps({"number": number, "time": collected, "exit": 2,
                                             "event": "STOPPED", "directory": out.name}) + "\n")
                    raise ValueError(f"Cannot compare {out / 'scan.json'}: {error}") from error
                event = "INITIAL" if last is None else "CHANGED"
                if last is not None and code == 0 and prior_code != 0:
                    event = "RECOVERED"
                pin = summary["scan_sha256"]
                previous = report
                last = key
                changes.append((collected, event, out.name, summary["status"], summary["counts"]))
                retained += 1
                pending = folder / "index.tmp"
                pending.write_text(timeline(args.source, changes, retained), encoding="utf-8")
                pending.replace(folder / "index.html")
                if number == 1:
                    print(folder / "index.html")
            else:
                event = "UNCHANGED"
            prior_code = code
            record = {"number": number, "time": collected, "exit": code, "event": event,
                      "status": summary["status"], "counts": summary["counts"],
                      "directory": out.name, "retained_scan_sha256": pin}
            events.write(json.dumps(record) + "\n")
            events.flush()
            print(collected, event, summary["status"], flush=True)
            if args.runs is None or number < args.runs:
                time.sleep(args.watch)
    return worst


def main():
    parser = argparse.ArgumentParser(description="Review an offline EFI snapshot against an approved inventory")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    approval = parser.add_mutually_exclusive_group(required=True)
    approval.add_argument("--manifest-sha256")
    approval.add_argument("--approvals", type=Path)
    parser.add_argument("--approvals-sha256")
    parser.add_argument("--baseline-id")
    parser.add_argument("--min-catalog-generation", type=int)
    parser.add_argument("--source", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--collected-at", help="Snapshot acquisition time for a single scan")
    mode.add_argument("--watch", type=int, metavar="SECONDS",
                      help="Observe a stable offline copy in the foreground every 5 seconds or longer")
    parser.add_argument("--runs", type=int, help="Stop after this many observations in watch mode")
    parser.add_argument("--cert", type=Path)
    parser.add_argument("--sbat-min", action="append", default=[], metavar="NAME=GENERATION")
    parser.add_argument("--previous", type=Path, help="Earlier scan.json from the same source")
    parser.add_argument("--previous-sha256")
    parser.add_argument("--reports", type=Path, default=ROOT / "lab/reports")
    args = parser.parse_args()
    if args.approvals is None:
        if any(v is not None for v in (args.approvals_sha256, args.baseline_id, args.min_catalog_generation)):
            parser.error("Catalog options require --approvals")
    elif not args.approvals_sha256 or not args.baseline_id:
        parser.error("--approvals requires --approvals-sha256 and --baseline-id")
    if args.min_catalog_generation is not None and not 1 <= args.min_catalog_generation < 2**64:
        parser.error("Expected a positive 64-bit catalog generation")
    if (args.previous is None) != (args.previous_sha256 is None):
        parser.error("--previous and --previous-sha256 must be used together")
    if args.watch is not None and args.watch < 5:
        parser.error("--watch requires an interval of at least five seconds")
    if args.runs is not None and (args.watch is None or args.runs < 1):
        parser.error("--runs requires --watch and a positive count")
    if args.reports.resolve().is_relative_to(args.root.resolve()):
        parser.error("Keep reports outside the input tree")
    if not RELEASE.is_file():
        raise SystemExit("Run cargo build --release --locked first.")
    previous = read_previous(args.previous, args.previous_sha256) if args.previous else None
    verification = ["--inspect"]
    if args.approvals is None:
        verification.extend(["--manifest-sha256", args.manifest_sha256])
    else:
        verification.extend(["--approvals", args.approvals, "--approvals-sha256",
                             args.approvals_sha256, "--baseline-id", args.baseline_id])
        if args.min_catalog_generation is not None:
            verification.extend(["--min-catalog-generation", str(args.min_catalog_generation)])
    if args.cert:
        verification.extend(["--cert", args.cert])
    for rule in args.sbat_min:
        verification.extend(["--sbat-min", rule])
    args.reports.mkdir(exist_ok=True, parents=True)
    if args.watch is not None:
        return watch(args, verification, previous)
    out = Path(tempfile.mkdtemp(prefix="audit-", dir=args.reports))
    code, report = scan(RELEASE, args.root, args.manifest, verification, args.source,
                        args.collected_at, out / "scan.json")
    save_audit(out, report, previous, args.previous_sha256)
    return code


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("Audit stopped.", file=sys.stderr)
        raise SystemExit(130)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Audit incomplete: {error}", file=sys.stderr)
        raise SystemExit(2) from error
