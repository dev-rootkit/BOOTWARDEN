import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

from binaries import RELEASE, ROOT
from validate import save_report, validate


LAB = ROOT / "lab"
LOCK = ROOT / "Cargo.lock"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, encoding="utf-8").strip()


def verify_artifact(messages):
    for line in messages.splitlines():
        event = json.loads(line)
        if (event["reason"] == "compiler-artifact" and event.get("executable")
                and event["target"]["name"] == "bootwarden"
                and Path(event["executable"]) == RELEASE):
            return
    raise ValueError(f"Cargo did not build the expected executable at {RELEASE}")


def source_state():
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", *args], cwd=ROOT,
                                       stderr=subprocess.DEVNULL).strip()

    try:
        if Path(os.fsdecode(git("rev-parse", "--show-toplevel"))).resolve() != ROOT:
            return None
        revision = git("rev-parse", "--verify", "HEAD").decode("ascii")
        dirty = bool(git("status", "--porcelain", "--untracked-files=normal"))
    except (OSError, subprocess.CalledProcessError):
        return None
    return {"commit": revision, "dirty": dirty}


def verify_report(path, pin):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", pin):
        raise ValueError("Expected 64 hexadecimal digits for the release report SHA-256")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != pin.lower():
        raise ValueError("Release report SHA-256 mismatch")
    report = json.loads(raw)
    if not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] != 1:
        raise ValueError("Unsupported release report")
    for key, file in (("binary_sha256", RELEASE), ("cargo_lock_sha256", LOCK),
                      ("validation_sha256", path.parent / "validation.json")):
        if digest(file) != report.get(key):
            raise ValueError(f"SHA-256 mismatch: {file.name}")


def build():
    import tomllib

    source = source_state()
    lock = digest(LOCK)
    package = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["package"]
    flags = ("--release", "--locked", "--target-dir", ROOT / "target")
    verify_artifact(output("cargo", "build", *flags, "--message-format=json-render-diagnostics"))
    binary = digest(RELEASE)
    version = output(RELEASE, "--version")
    if version != f"{package['name']} {package['version']}":
        raise ValueError(f"Unexpected CLI version: {version}")
    print(version, flush=True)
    subprocess.run(["cargo", "test", *flags], cwd=ROOT, check=True)
    os.environ["BOOTWARDEN_TEST_PROFILE"] = "release"
    suite = unittest.defaultTestLoader.discover(str(LAB))
    result = unittest.TextTestRunner().run(suite)
    if not result.wasSuccessful() or result.testsRun == len(result.skipped):
        raise ValueError("Python checks failed or no tests ran")
    validation = validate(RELEASE)
    if digest(RELEASE) != binary or digest(LOCK) != lock:
        raise ValueError("Executable or Cargo.lock changed during verification")
    if source_state() != source:
        raise ValueError("Git revision or working tree status changed during verification")

    reports = LAB / "reports"
    reports.mkdir(exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="release-", dir=reports))
    if save_report(validation, directory):
        raise ValueError("ESP validation failed")
    report = {
        "schema": 1, "version": version, "source": source,
        "binary_sha256": binary, "cargo_lock_sha256": lock,
        "rustc": output("rustc", "--version"), "cargo": output("cargo", "--version"),
        "python": platform.python_version(), "system": platform.system(), "arch": platform.machine(),
        "rust_tests": "passed", "python_tests_passed": result.testsRun - len(result.skipped),
        "skipped": [{"test": test.id(), "reason": reason} for test, reason in result.skipped],
        "validation_sha256": digest(directory / "validation.json"),
    }
    path = directory / "release.json"
    raw = (json.dumps(report, indent=2) + "\n").encode()
    path.write_bytes(raw)
    pin = hashlib.sha256(raw).hexdigest()
    verify_report(path, pin)
    print(path)
    print(f"Binary SHA-256 {binary}")
    print(f"Report SHA-256 {pin}")
    print(shlex.join(["python3", "lab/check_release.py", "--verify",
                      path.relative_to(ROOT).as_posix(), "--report-sha256", pin]))
    print("PASS: release checks completed")


def main():
    parser = argparse.ArgumentParser(description="Build and test BootWarden or verify saved files")
    parser.add_argument("--verify", type=Path, metavar="REPORT",
                        help="verify a saved release.json without running the binary")
    parser.add_argument("--report-sha256", metavar="DIGEST",
                        help="trusted release report digest recorded at build time")
    args = parser.parse_args()
    if (args.verify is None) != (args.report_sha256 is None):
        parser.error("--verify and --report-sha256 must be used together")
    if args.verify is None:
        build()
    else:
        verify_report(args.verify, args.report_sha256)
        print("PASS: release report, binary, Cargo.lock and validation.json match")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ImportError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Release check failed: {error}") from error
