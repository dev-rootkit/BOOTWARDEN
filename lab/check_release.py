import hashlib
import json
import os
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from binaries import RELEASE, ROOT
from validate import save_report, validate


LAB = ROOT / "lab"
LOCK = ROOT / "Cargo.lock"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def main():
    import tomllib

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

    reports = LAB / "reports"
    reports.mkdir(exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="release-", dir=reports))
    if save_report(validation, directory):
        raise ValueError("ESP validation failed")
    report = {
        "schema": 1, "version": version, "binary_sha256": binary, "cargo_lock_sha256": lock,
        "rustc": output("rustc", "--version"), "cargo": output("cargo", "--version"),
        "python": platform.python_version(), "system": platform.system(), "arch": platform.machine(),
        "rust_tests": "passed", "python_tests_passed": result.testsRun - len(result.skipped),
        "skipped": [{"test": test.id(), "reason": reason} for test, reason in result.skipped],
        "validation_sha256": digest(directory / "validation.json"),
    }
    path = directory / "release.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(path)
    print(f"SHA-256 {binary}")
    print("PASS: release checks completed")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ImportError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Release check failed: {error}") from error
