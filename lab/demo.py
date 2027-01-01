import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from audit import save_audit, sha
from binaries import RELEASE, ROOT
from compare import scan
from pe_fixture import with_sbat


def sample(generation):
    metadata = f"sbat,1,Format,sbat,1,\nloader,{generation},Example,loader,1.0,\n"
    return with_sbat(metadata.encode())


def demo(cli, reports):
    reports.mkdir(exist_ok=True, parents=True)
    out = Path(tempfile.mkdtemp(prefix="demo-", dir=reports))
    with tempfile.TemporaryDirectory() as tmp:
        reference = Path(tmp) / "reference"
        snapshot = Path(tmp) / "snapshot"
        folder = reference / "EFI" / "demo"
        folder.mkdir(parents=True)
        for name in ("loader.efi", "fallback.efi", "tools.efi"):
            (folder / name).write_bytes(sample(5))
        raw = subprocess.check_output([cli, "inventory", "--root", reference, "--id", "demo-v1"])
        manifest = out / "baseline.json"
        manifest.write_bytes(raw)
        verification = ["--manifest-sha256", sha(raw), "--inspect", "--sbat-min", "loader=4"]
        source = "Synthetic demo"
        collected = datetime.now(timezone.utc).isoformat()
        prior = out / "reference.json"
        code, before = scan(cli, reference, manifest, verification, source, collected, prior)
        if code:
            raise ValueError(f"Unexpected reference result. Check {prior}")
        shutil.copytree(reference, snapshot)
        folder = snapshot / "EFI" / "demo"
        (folder / "loader.efi").write_bytes(sample(3))
        (folder / "fallback.efi").unlink()
        (folder / "diagnostic.efi").write_bytes(sample(4))
        code, after = scan(cli, snapshot, manifest, verification, source,
                           datetime.now(timezone.utc).isoformat(), out / "scan.json")
        summary = save_audit(out, after, before, sha(prior.read_bytes()))
    results = {row["path"]: row for row in summary["rows"]}
    loader = results["EFI/demo/loader.efi"]
    expected = {"loader": "CHANGED", "fallback": "MISSING", "tools": "MATCH", "diagnostic": "ADDED"}
    if (code != 1 or len(results) != 4
            or any(results[f"EFI/demo/{name}.efi"]["verdict"] != value for name, value in expected.items())
            or loader["warnings"] != ["SBAT_BELOW_MINIMUM"]
            or [item["slot"] for item in loader["sections"]] != [1]):
        raise ValueError(f"Unexpected demo outcome. Check {out}")
    print("PASS: synthetic audit found the expected differences and SBAT warning")
    return out


if __name__ == "__main__":
    if not RELEASE.is_file():
        raise SystemExit("Run cargo build --release --locked first.")
    demo(RELEASE, ROOT / "lab/reports")
