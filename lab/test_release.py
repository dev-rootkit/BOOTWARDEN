import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from binaries import DEBUG, RELEASE, ROOT, scanner_for_tests
from check_release import source_state, verify_artifact, verify_report


class ReleaseTests(unittest.TestCase):
    def test_records_revision_and_local_edits(self):
        revision = b"f" * 64
        for status in (b"", b" M Cargo.toml", b"?? new.rs"):
            with patch("subprocess.check_output", side_effect=[os.fsencode(ROOT), revision, status]):
                self.assertEqual(source_state(), {"commit": revision.decode(), "dirty": bool(status)})

    def test_missing_git_or_parent_checkout_is_unattributed(self):
        with patch("subprocess.check_output", side_effect=FileNotFoundError):
            self.assertIsNone(source_state())
        with patch("subprocess.check_output", return_value=os.fsencode(ROOT.parent)):
            self.assertIsNone(source_state())

    def test_selects_release_without_debug_fallback(self):
        with patch.dict(os.environ, {"BOOTWARDEN_TEST_PROFILE": "release"}):
            self.assertEqual(scanner_for_tests(), RELEASE)
        with patch.dict(os.environ):
            os.environ.pop("BOOTWARDEN_TEST_PROFILE", None)
            self.assertEqual(scanner_for_tests(), DEBUG)

    def test_requires_the_executable_from_this_build(self):
        finished = json.dumps({"reason": "build-finished", "success": True})
        artifact = {"reason": "compiler-artifact", "target": {"name": "bootwarden"},
                    "executable": str(RELEASE)}
        verify_artifact(json.dumps(artifact) + "\n" + finished)
        for path in (None, str(DEBUG), str(RELEASE.parent / "other")):
            with self.subTest(path=path), self.assertRaises(ValueError):
                verify_artifact(json.dumps(dict(artifact, executable=path)) + "\n" + finished)


class SavedReportTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.path = root / "release.json"
        self.binary = root / "bootwarden"
        self.lock = root / "Cargo.lock"
        self.validation = root / "validation.json"
        self.enterContext(patch("check_release.RELEASE", self.binary))
        self.enterContext(patch("check_release.LOCK", self.lock))
        report = {"schema": 1}
        for key, file in (("binary_sha256", self.binary), ("cargo_lock_sha256", self.lock),
                          ("validation_sha256", self.validation)):
            data = file.name.encode()
            file.write_bytes(data)
            report[key] = hashlib.sha256(data).hexdigest()
        self.path.write_bytes(json.dumps(report).encode())
        self.pin = hashlib.sha256(self.path.read_bytes()).hexdigest()

    def test_offline_match_without_executing_cli(self):
        with patch("subprocess.Popen", side_effect=AssertionError):
            verify_report(self.path, self.pin.upper())

    def test_detects_each_changed_file(self):
        for file in (self.binary, self.lock, self.validation):
            original = file.read_bytes()
            file.write_bytes(original + b"!")
            with self.subTest(file=file.name), self.assertRaisesRegex(ValueError, file.name):
                verify_report(self.path, self.pin)
            file.write_bytes(original)

    def test_verifies_report_before_parsing(self):
        self.path.write_bytes(b"invalid")
        with self.assertRaisesRegex(ValueError, "Release report SHA-256 mismatch"):
            verify_report(self.path, self.pin)
        with self.assertRaisesRegex(ValueError, "64 hexadecimal"):
            verify_report(self.path, "")

    def test_missing_validation_and_unsupported_schema(self):
        self.validation.unlink()
        with self.assertRaises(FileNotFoundError):
            verify_report(self.path, self.pin)
        self.path.write_bytes(b'{"schema": 2}')
        with self.assertRaisesRegex(ValueError, "Unsupported release report"):
            verify_report(self.path, hashlib.sha256(self.path.read_bytes()).hexdigest())

    def test_partial_arguments_never_build(self):
        for option, value in (("--verify", self.path), ("--report-sha256", self.pin)):
            proc = subprocess.run([sys.executable, ROOT / "lab/check_release.py", option, value],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("must be used together", proc.stderr)


if __name__ == "__main__":
    unittest.main()
