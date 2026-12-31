"""Compare two local BootWarden guests without mounting either disk on the host."""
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


def compare(base, clone):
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
        # Reproducibility check only. Neither disk is an independent trust anchor.
        pin = hashlib.sha256(ref.stdout).hexdigest()
        result = sp.run([cli, "scan", "--root", work / "snapshot",
                         "--manifest", manifest, "--manifest-sha256", pin,
                         "--source", "lab-restored", "--collected-at", collected],
                        stdout=sp.PIPE)
        report = json.loads(result.stdout)
        counts = Counter(f["verdict"] for f in report["findings"])
        out = Path(tempfile.mkdtemp(prefix="restore-", dir=reports))
        (out / "baseline.json").write_bytes(ref.stdout)
        (out / "scan.json").write_bytes(result.stdout)
        print("Lab comparison only |", report["coverage"], "|", dict(counts))
        print(out / "scan.json")
        return result.returncode


def run_comparison(base, clone):
    try:
        return compare(base, clone)
    except (ValueError, tarfile.TarError, OSError, sp.CalledProcessError) as exc:
        print(f"Comparison incomplete: {exc}")
        return 2
