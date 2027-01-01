import hashlib
import json
import shutil
import subprocess as sp
import tarfile
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from binaries import RELEASE


def unpack(archive, root):
    root.mkdir()
    with tarfile.open(archive, "r:") as stream:
        for item in stream:
            path = PurePosixPath(item.name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Unsafe path in ESP export")
            dest = root.joinpath(*path.parts)
            if item.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            elif item.isreg():
                dest.parent.mkdir(parents=True, exist_ok=True)
                with stream.extractfile(item) as src, dest.open("xb") as out:
                    shutil.copyfileobj(src, out)
            else:
                raise ValueError("Unexpected link or special file in ESP export")


def export(vm, root):
    disk = vm / "disk.qcow2"
    if disk.is_symlink() or not disk.is_file():
        raise ValueError(f"Expected local lab image: {disk}")
    archive = root.with_suffix(".tar")
    print(f"Reading {vm.name} ESP ...", flush=True)
    sp.run(["guestfish", "--ro", "--format=qcow2", "-a", str(disk),
            "-m", "/dev/sda1:/:ro:vfat", "tar-out", "/", str(archive)], check=True)
    unpack(archive, root)
    archive.unlink()
    if not any(p.name.lower() == "efi" and p.is_dir() for p in root.iterdir()):
        raise ValueError("Partition 1 lacks an EFI directory. Check lab layout.")


def run_scan(cli, root, manifest, verification, source, collected):
    result = sp.run([cli, "scan", "--root", root, "--manifest", manifest,
                     *verification, "--source", source,
                     "--collected-at", collected], stdout=sp.PIPE)
    if result.returncode not in (0, 1, 2):
        raise ValueError(f"Scanner exited with {result.returncode}")
    return result.returncode, json.loads(result.stdout), result.stdout


def scan(cli, root, manifest, verification, source, collected, output):
    code, report, raw = run_scan(cli, root, manifest, verification, source, collected)
    output.write_bytes(raw)
    counts = Counter(f["verdict"] for f in report["findings"])
    print(source, "|", report["coverage"], "|", dict(counts))
    print(output)
    return code, report


def check_findings(report, expected, coverage, errors, name):
    findings = report["findings"]
    actual = {f["path"].lower(): f["verdict"] for f in findings}
    if (report["coverage"] != coverage or report["errors"] != errors
            or len(findings) != len(expected) or actual != expected):
        raise ValueError(f"Unexpected scan results. Inspect {name}")


def verify_approvals(cli, work, manifest, pin, collected, out, original_id, changes):
    scratch = work / "exercise"
    candidate = out / "candidate.json"
    candidate_id = "lab-update"
    raw = sp.check_output([cli, "inventory", "--root", scratch, "--id", candidate_id])
    candidate.write_bytes(raw)
    new_pin = hashlib.sha256(raw).hexdigest()
    review = sp.run([cli, "review", "--manifest", manifest, "--manifest-sha256", pin,
                     "--candidate", candidate], stdout=sp.PIPE)
    (out / "review.json").write_bytes(review.stdout)
    report = json.loads(review.stdout)
    if review.returncode != 1 or report.get("candidate_sha256") != new_pin:
        raise ValueError("Unexpected update review. Inspect review.json")
    check_findings(report, changes, "complete", [], "review.json")

    pins = {original_id: pin, candidate_id: new_pin}
    entries = [{"id": name, "manifest_sha256": digest} for name, digest in pins.items()]
    minimum = 2

    def write_catalog(name, generation, baselines):
        catalog = out / name
        data = json.dumps({"schema": 2, "generation": generation, "baselines": baselines},
                          indent=2).encode()
        catalog.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        args = ("--approvals", catalog, "--approvals-sha256", digest,
                "--min-catalog-generation", str(minimum), "--baseline-id")
        return args, digest

    args, catalog_pin = write_catalog("approvals.json", 2, entries)
    old_args, old_pin = write_catalog("previous-approvals.json", 1, entries[:1])

    def verify_version(root, path, selected, excluded, label):
        name = f"{label}.json"
        code, result = scan(cli, root, path, (*args, selected), label, collected, out / name)
        if (code != 0 or result["baseline"] != selected
                or result["manifest_sha256"] != pins[selected]
                or result.get("catalog_generation") != 2
                or result.get("min_catalog_generation") != minimum
                or result["approvals_sha256"] != catalog_pin):
            raise ValueError(f"Wrong baseline selection. Inspect {name}")
        expected = {key: "MATCH" for key, verdict in changes.items() if verdict != excluded}
        check_findings(result, expected, "complete", [], name)

    verify_version(scratch, candidate, candidate_id, "MISSING", "update")
    code, rejected = scan(cli, scratch, candidate, (*args, original_id), "wrong-version",
                          collected, out / "wrong-version.json")
    if code != 2:
        raise ValueError("Wrong baseline accepted. Inspect wrong-version.json")
    check_findings(rejected, {}, "incomplete", ["manifest digest mismatch"], "wrong-version.json")
    code, stale = scan(cli, work / "snapshot", manifest, (*old_args, original_id), "stale-catalog",
                       collected, out / "stale-catalog.json")
    if code != 2:
        raise ValueError("Stale catalog accepted. Inspect stale-catalog.json")
    check_findings(stale, {}, "incomplete", ["catalog generation 1 is below minimum 2"],
                   "stale-catalog.json")
    verify_version(work / "snapshot", manifest, original_id, "ADDED", "rollback")
    for path, digest in ((out / "approvals.json", catalog_pin), (out / "previous-approvals.json", old_pin),
                         (candidate, new_pin), (manifest, pin)):
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Approval input changed during verification: {path.name}")


def verify_changes(cli, work, manifest, pin, collected, out, clean):
    scratch = work / "exercise"
    shutil.copytree(work / "snapshot", scratch)
    files = sorted(p for p in scratch.rglob("*")
                   if p.is_file() and p.name.lower().endswith(".efi"))
    if len(files) < 2:
        raise ValueError("Need at least two EFI files for the comparison")
    changed, missing = files[:2]
    added = scratch / "BW-LAB-ADDED.efi"
    if any(p.name.lower() == added.name.lower() for p in scratch.iterdir()):
        raise ValueError("Reserved fixture name already present")

    expected = {p.relative_to(scratch).as_posix().lower(): "MATCH" for p in files}
    check_findings(clean, expected, "complete", [], "scan.json")

    changed.write_bytes(b"BootWarden inert replacement, no executable code")
    missing.unlink()
    added.write_bytes(b"BootWarden inert addition")
    for path, state in ((changed, "CHANGED"), (missing, "MISSING"), (added, "ADDED")):
        expected[path.relative_to(scratch).as_posix().lower()] = state

    direct = ("--manifest-sha256", pin)
    code, report = scan(cli, scratch, manifest, direct, "lab-exercise", collected,
                        out / "exercise.json")
    if code != 1:
        raise ValueError(f"Expected exit 1, got {code}. Inspect exercise.json")
    check_findings(report, expected, "complete", [], "exercise.json")
    verify_approvals(cli, work, manifest, pin, collected, out, clean["baseline"], expected)

    skipped = scratch / "BW-LAB-Δ"
    skipped.mkdir()
    relative = missing.relative_to(scratch)
    shutil.copyfile(work / "snapshot" / relative, skipped / missing.name)
    expected[relative.as_posix().lower()] = "UNKNOWN"
    code, report = scan(cli, scratch, manifest, direct, "lab-incomplete", collected,
                        out / "incomplete.json")
    if code != 2:
        raise ValueError(f"Expected exit 2, got {code}. Inspect incomplete.json")
    check_findings(report, expected, "incomplete", [f"unsupported path: {skipped.name}"],
                   "incomplete.json")
    print("PASS: scans, update, stale catalog rejection and rollback verified")
    return 0


def compare(base, clone, exercise=False, validate=False, inspect=False):
    lab = Path(__file__).resolve().parent
    cli = RELEASE
    if not cli.is_file():
        raise SystemExit("Run cargo build --release --locked first.")
    if not shutil.which("guestfish"):
        raise SystemExit("Run python3 lab/vm.py setup --kali-only --with-guestfish")
    reports = lab / "reports"
    reports.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=reports) as tmp:
        work = Path(tmp)
        export(base, work / "reference")
        export(clone, work / "snapshot")
        return compare_exports(cli, work, reports, exercise, validate, inspect)


def compare_exports(cli, work, reports, exercise=False, validate=False, inspect=False):
    collected = datetime.now(timezone.utc).isoformat()
    ref = sp.run([cli, "inventory", "--root", work / "reference",
                  "--id", "lab-baseline"], stdout=sp.PIPE)
    if ref.returncode:
        raise ValueError(f"Inventory failed: {ref.stdout.decode()}")
    manifest = work / "baseline.json"
    manifest.write_bytes(ref.stdout)
    pin = hashlib.sha256(ref.stdout).hexdigest()
    out = Path(tempfile.mkdtemp(prefix="restore-", dir=reports))
    (out / "baseline.json").write_bytes(ref.stdout)
    verification = ["--manifest-sha256", pin]
    if inspect:
        verification.append("--inspect")
    code, report = scan(cli, work / "snapshot", manifest, verification, "lab-restored",
                        collected, out / "scan.json")
    if inspect:
        from audit import save_audit
        reference_path = out / "reference.json"
        _, reference = scan(cli, work / "reference", manifest, verification, "lab-reference",
                            collected, reference_path)
        save_audit(out, report, reference, hashlib.sha256(reference_path.read_bytes()).hexdigest(),
                   lab_reference=True)
    if code and (not inspect or report.get("file_coverage") != "complete" or not report["findings"]
                 or any(item["verdict"] != "MATCH" for item in report["findings"])):
        if exercise or validate:
            print("Further checks skipped because the initial scan did not match.")
        return code
    if validate:
        from validate import save_report, validate_export
        result = validate_export(cli, work / "snapshot", manifest, pin, collected)
        outcome = max(code, save_report(result, out))
        if code:
            print(f"PE inspection needs attention. Inspect {out / 'report.html'}")
        return outcome
    if exercise:
        return verify_changes(cli, work, manifest, pin, collected, out, report)
    return code


def run_comparison(base, clone, exercise=False, validate=False, inspect=False):
    try:
        return compare(base, clone, exercise, validate, inspect)
    except (ValueError, tarfile.TarError, OSError, sp.SubprocessError) as exc:
        print(f"Comparison incomplete: {exc}")
        return 2
