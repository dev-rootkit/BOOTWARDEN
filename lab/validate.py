import hashlib
import json
import shutil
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


def fixtures(original=ORIGINAL, boot=BOOT, loader=LOADER, extra=EXTRA, replacement=b"version 2"):
    matches = dict.fromkeys(original, "MATCH")
    changed = {**original, loader: replacement}
    remaining = {path: data for path, data in original.items() if path != loader}
    yield "unchanged", original, matches, 0
    yield "case-only", {path.swapcase(): data for path, data in original.items()}, matches, 0
    yield "non-efi", {**original, "BW-VALIDATE.txt": b"notes"}, matches, 0
    yield "same-size-update", changed, {**matches, loader: "CHANGED"}, 1
    yield "repeat-update", changed, {**matches, loader: "CHANGED"}, 1
    yield "empty-file", {**original, boot: b""}, {**matches, boot: "CHANGED"}, 1
    yield "addition", {**original, extra: b"new"}, {**matches, extra: "ADDED"}, 1
    yield "removal", remaining, {**matches, loader: "MISSING"}, 1
    yield "rename", {**remaining, extra: original[loader]}, {
        **matches, loader: "MISSING", extra: "ADDED"
    }, 1
    yield "partial", {**remaining, boot: b"", "\u0394/loader.efi": b"skipped"}, {
        **matches, boot: "CHANGED", loader: "UNKNOWN"
    }, 2
    yield "empty-tree", {}, dict.fromkeys(original, "UNKNOWN"), 2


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
        "errors": report["errors"],
        "expected_changes": len(changes), "expected_matches": list(expected.values()).count("MATCH"),
        "expected_unknown": list(expected.values()).count("UNKNOWN"),
        "misses": sorted(changes - alerts), "false_alarms": sorted(alerts - changes),
    }


def run_cases(cli, manifest, pin, cases, collected):
    results = []
    for name, files, expected, code in cases:
        with tempfile.TemporaryDirectory(prefix="bw-case-", dir=manifest.parent) as tmp:
            root = Path(tmp)
            for path, data in files.items():
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                if isinstance(data, Path):
                    shutil.copyfile(data, dest)
                else:
                    dest.write_bytes(data)
            proc = subprocess.run([cli, "scan", "--root", root, "--manifest", manifest,
                                   "--manifest-sha256", pin, "--source", name,
                                   "--collected-at", collected],
                                  stdout=subprocess.PIPE, timeout=60)
            result = assess(expected, code, json.loads(proc.stdout), proc.returncode)
            if hashlib.sha256(manifest.read_bytes()).hexdigest() != pin:
                raise ValueError(f"{name}: baseline changed")
            results.append({"case": name, **result})
    counts = Counter()
    for result in results:
        for key in ("expected_changes", "expected_matches", "expected_unknown"):
            counts[key] += result[key]
        for key in ("misses", "false_alarms"):
            counts[key] += len(result[key])
    return {"schema": 1, "passed": all(r["passed"] for r in results),
            "manifest_sha256": pin, "collected_at": collected,
            "counts": dict(counts), "cases": results}


def validate(cli):
    entries = [{"path": p, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
               for p, data in ORIGINAL.items()]
    raw = json.dumps({"schema": 1, "id": "validation-v1", "files": entries}).encode()
    pin = hashlib.sha256(raw).hexdigest()
    with tempfile.TemporaryDirectory(prefix="bw-validation-") as tmp:
        manifest = Path(tmp) / "baseline.json"
        manifest.write_bytes(raw)
        report = run_cases(cli, manifest, pin, fixtures(), "2027-01-01T00:00:00Z")
    return {**report, "mode": "synthetic", "baseline_files": len(entries)}


def validate_export(cli, snapshot, manifest, pin, collected):
    original = {p.relative_to(snapshot).as_posix(): p for p in sorted(snapshot.rglob("*"))
                if p.is_file() and p.name.lower().endswith(".efi")}
    targets = [name for name, path in original.items() if path.stat().st_size]
    if len(targets) < 2:
        raise ValueError("Validation needs two nonempty EFI files")
    boot, loader = targets[:2]
    extra = "BW-VALIDATE.efi"
    reserved = {extra.lower(), "bw-validate.txt"}
    if any(name.split("/")[0].lower() in reserved for name in original):
        raise ValueError("Reserved validation name already present")
    with tempfile.TemporaryDirectory(prefix="bw-input-", dir=manifest.parent) as tmp:
        replacement = Path(tmp) / "replacement"
        with original[loader].open("rb") as src, replacement.open("xb") as dest:
            dest.write(b"B" if src.read(1) == b"A" else b"A")
            dest.truncate(original[loader].stat().st_size)
        cases = fixtures(original, boot, loader, extra, replacement)
        report = run_cases(cli, manifest, pin, cases, collected)
    return {**report, "mode": "guest-export", "baseline_files": len(original)}


def save_report(report, directory):
    path = directory / "validation.json"
    with path.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    for case in report["cases"]:
        print("PASS" if case["passed"] else "FAIL", case["case"])
    print(path)
    counts = report["counts"]
    print(f"{len(report['cases'])} cases | {counts['misses']} misses | "
          f"{counts['false_alarms']} false alarms")
    if not report["passed"]:
        return 1
    print("PASS: all ESP verdicts and coverage checks verified")
    return 0


def main():
    cli = LAB.parent / "target/release/bootwarden"
    if sys.platform == "win32":
        cli = cli.with_suffix(".exe")
    if not cli.is_file():
        raise SystemExit("Run cargo build --release --locked first.")
    report = validate(cli)
    reports = LAB / "reports"
    reports.mkdir(exist_ok=True)
    raise SystemExit(save_report(report, Path(tempfile.mkdtemp(prefix="validation-", dir=reports))))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from error
