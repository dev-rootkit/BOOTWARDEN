import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


CLI = Path(__file__).resolve().parents[1] / "target/release/bootwarden"
BANK = Path("/sys/class/tpm/tpm0/pcr-sha256")
LIMIT = 32 * 1024 * 1024


def run_check(cli, source, *args, data=b""):
    result = subprocess.run([cli, "pcr", *args], input=data, stdout=subprocess.PIPE, timeout=60)
    report = json.loads(result.stdout)
    checks = report["checks"]
    if (result.returncode != 0 or report["coverage"] != "complete"
            or report["log_source"] != source or report["log_error"] is not None
            or [(c["pcr"], c["verdict"]) for c in checks] != [(4, "MATCH"), (7, "MATCH")]
            or any(c["extensions"] < 1 or c["missing_sha256"] != 0 for c in checks)):
        raise ValueError(f"{source} check failed: {json.dumps(report)}")
    for check in checks:
        print(f"{source} PCR {check['pcr']} MATCH ({check['extensions']} extensions)")
    return checks


def verify_saved(cli, bank, data, live):
    with TemporaryDirectory(prefix="bw-pcr-") as tmp:
        root = Path(tmp)
        (root / "binary_bios_measurements").write_bytes(data)
        for index in (4, 7):
            (root / f"pcr{index}.sha256").write_bytes((bank / str(index)).read_bytes())
        saved = run_check(cli, "offline", "--offline", root)
    if live != saved:
        raise ValueError("Live and offline PCR checks differ")


def main():
    if sys.platform != "linux" or os.geteuid() == 0:
        raise SystemExit("Run as a regular Linux user. Only the event log reader may need sudo.")
    if not CLI.is_file():
        raise SystemExit("Run cargo build --release --locked first.")
    if sys.stdin.isatty():
        raise SystemExit("Pipe this boot's binary event log to stdin.")
    data = sys.stdin.buffer.read(LIMIT + 1)
    if not data or len(data) > LIMIT:
        raise ValueError("Expected a nonempty binary event log of at most 32 MiB")
    live = run_check(CLI, "stdin", "--log-stdin", data=data)
    verify_saved(CLI, BANK, data, live)
    print("PASS: live and offline PCR 4 and 7 match")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from error
