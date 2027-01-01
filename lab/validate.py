import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path


LAB = Path(__file__).resolve().parent
BOOT = "EFI/BOOT/BOOTX64.EFI"
LOADER = "EFI/demo/loader.efi"
EXTRA = "EFI/demo/second.efi"
ORIGINAL = {BOOT: b"fallback", LOADER: b"version 1"}
MATCHES = {BOOT: "MATCH", LOADER: "MATCH"}
DIFFERENCES = {"CHANGED", "MISSING", "ADDED"}


def fixtures():
    changed = {**ORIGINAL, LOADER: b"version 2"}
    yield "unchanged", ORIGINAL, MATCHES, 0
    yield "case-only", {BOOT.lower(): ORIGINAL[BOOT], LOADER: ORIGINAL[LOADER]}, MATCHES, 0
    yield "non-efi", {**ORIGINAL, "EFI/demo/readme.txt": b"notes"}, MATCHES, 0
    yield "same-size-update", changed, {**MATCHES, LOADER: "CHANGED"}, 1
    yield "repeat-update", changed, {**MATCHES, LOADER: "CHANGED"}, 1
    yield "empty-file", {**ORIGINAL, BOOT: b""}, {**MATCHES, BOOT: "CHANGED"}, 1
    yield "addition", {**ORIGINAL, EXTRA: b"new"}, {**MATCHES, EXTRA: "ADDED"}, 1
    yield "removal", {BOOT: ORIGINAL[BOOT]}, {**MATCHES, LOADER: "MISSING"}, 1
    yield "rename", {BOOT: ORIGINAL[BOOT], EXTRA: ORIGINAL[LOADER]}, {
        **MATCHES, LOADER: "MISSING", EXTRA: "ADDED"
    }, 1
    yield "partial", {BOOT: b"modified", "EFI/\u0394/loader.efi": b"skipped"}, {
        BOOT: "CHANGED", LOADER: "UNKNOWN"
    }, 2
    yield "empty-tree", {}, {BOOT: "UNKNOWN", LOADER: "UNKNOWN"}, 2


def assess(expected, expected_exit, report, exit_code):
    expected = {p.lower(): v for p, v in expected.items()}
    findings = report["findings"]
    actual = {f["path"].lower(): f["verdict"] for f in findings}
    changes = {p for p, v in expected.items() if v in DIFFERENCES}
    alerts = {p for p, v in actual.items() if v in DIFFERENCES}
    coverage = "incomplete" if expected_exit == 2 else "complete"
    passed = (actual == expected and len(actual) == len(findings)
              and exit_code == expected_exit and report["coverage"] == coverage
              and bool(report["errors"]) == (expected_exit == 2))
    return {
        "passed": passed, "expected": expected, "observed": actual,
        "expected_exit": expected_exit, "exit": exit_code, "coverage": report["coverage"],
        "expected_changes": len(changes), "expected_matches": list(expected.values()).count("MATCH"),
        "expected_unknown": list(expected.values()).count("UNKNOWN"),
        "misses": sorted(changes - alerts), "false_alarms": sorted(alerts - changes),
    }


def validate(cli):
    entries = [{"path": p, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
               for p, data in ORIGINAL.items()]
    raw = json.dumps({"schema": 1, "id": "validation-v1", "files": entries}).encode()
    pin = hashlib.sha256(raw).hexdigest()
    results = []
    with tempfile.TemporaryDirectory(prefix="bw-validation-") as tmp:
        work = Path(tmp)
        manifest = work / "baseline.json"
        manifest.write_bytes(raw)
        for name, files, expected, code in fixtures():
            root = work / name
            root.mkdir()
            for path, data in files.items():
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
            proc = subprocess.run([cli, "scan", "--root", root, "--manifest", manifest,
                                   "--manifest-sha256", pin, "--source", name,
                                   "--collected-at", "2027-01-01T00:00:00Z"],
                                  stdout=subprocess.PIPE, timeout=15)
            result = assess(expected, code, json.loads(proc.stdout), proc.returncode)
            if manifest.read_bytes() != raw:
                raise ValueError(f"{name}: baseline changed")
            results.append({"case": name, **result})
    counts = Counter()
    for result in results:
        for key in ("expected_changes", "expected_matches", "expected_unknown"):
            counts[key] += result[key]
        for key in ("misses", "false_alarms"):
            counts[key] += len(result[key])
    return {"schema": 1, "passed": all(r["passed"] for r in results),
            "manifest_sha256": pin, "counts": dict(counts), "cases": results}


def main():
    cli = LAB.parent / "target/release/bootwarden"
    if sys.platform == "win32":
        cli = cli.with_suffix(".exe")
    if not cli.is_file():
        raise SystemExit("Run cargo build --release --locked first.")
    report = validate(cli)
    reports = LAB / "reports"
    reports.mkdir(exist_ok=True)
    path = Path(tempfile.mkdtemp(prefix="validation-", dir=reports)) / "validation.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for case in report["cases"]:
        print("PASS" if case["passed"] else "FAIL", case["case"])
    print(path)
    counts = report["counts"]
    print(f"{len(report['cases'])} cases | {counts['misses']} misses | "
          f"{counts['false_alarms']} false alarms")
    if not report["passed"]:
        raise SystemExit(1)
    print("PASS: all ESP verdicts and coverage checks verified")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from error
