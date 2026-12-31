import hashlib
import json
import shutil
import subprocess as sp
import tarfile
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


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


def scan(cli, root, manifest, pin, source, collected, output):
    result = sp.run([cli, "scan", "--root", root, "--manifest", manifest,
                     "--manifest-sha256", pin, "--source", source,
                     "--collected-at", collected], stdout=sp.PIPE)
    report = json.loads(result.stdout)
    output.write_bytes(result.stdout)
    counts = Counter(f["verdict"] for f in report["findings"])
    print(source, "|", report["coverage"], "|", dict(counts))
    print(output)
    return result.returncode, report


def check_findings(report, expected, coverage, errors, name):
    findings = report["findings"]
    actual = {f["path"].lower(): f["verdict"] for f in findings}
    if (report["coverage"] != coverage or report["errors"] != errors
            or len(findings) != len(expected) or actual != expected):
        raise ValueError(f"Unexpected scan results. Inspect {name}")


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

    code, report = scan(cli, scratch, manifest, pin, "lab-exercise", collected,
                        out / "exercise.json")
    if code != 1:
        raise ValueError(f"Expected exit 1, got {code}. Inspect exercise.json")
    check_findings(report, expected, "complete", [], "exercise.json")

    skipped = scratch / "BW-LAB-Δ"
    skipped.mkdir()
    relative = missing.relative_to(scratch)
    shutil.copyfile(work / "snapshot" / relative, skipped / missing.name)
    expected[relative.as_posix().lower()] = "UNKNOWN"
    code, report = scan(cli, scratch, manifest, pin, "lab-incomplete", collected,
                        out / "incomplete.json")
    if code != 2:
        raise ValueError(f"Expected exit 2, got {code}. Inspect incomplete.json")
    check_findings(report, expected, "incomplete", [f"unsupported path: {skipped.name}"],
                   "incomplete.json")
    print("PASS: complete and incomplete scans verified")
    return 0


def compare(base, clone, exercise=False):
    lab = Path(__file__).resolve().parent
    cli = lab.parent / "target/release/bootwarden"
    if not cli.is_file():
        raise SystemExit("Run cargo build --release first.")
    if not shutil.which("guestfish"):
        raise SystemExit("Run python3 lab/vm.py setup --kali-only --with-guestfish")
    reports = lab / "reports"
    reports.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=reports) as tmp:
        work = Path(tmp)
        export(base, work / "reference")
        export(clone, work / "snapshot")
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
        code, report = scan(cli, work / "snapshot", manifest, pin, "lab-restored",
                            collected, out / "scan.json")
        if exercise and code == 0:
            return verify_changes(cli, work, manifest, pin, collected, out, report)
        if exercise:
            print("Exercise skipped because the initial scan did not match.")
        return code


def run_comparison(base, clone, exercise=False):
    try:
        return compare(base, clone, exercise)
    except (ValueError, tarfile.TarError, OSError, sp.CalledProcessError) as exc:
        print(f"Comparison incomplete: {exc}")
        return 2
