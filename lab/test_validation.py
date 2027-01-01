import hashlib
import io
import json
import shutil
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from compare import compare_exports
from validate import BOOT, LOADER, MATCHES, ORIGINAL, assess, validate

CLI = Path(__file__).resolve().parents[1] / "target/debug/bootwarden"
if sys.platform == "win32":
    CLI = CLI.with_suffix(".exe")


class ExportValidationTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.reference = self.work / "reference"
        self.snapshot = self.work / "snapshot"
        for folder in ("BOOT", "debian"):
            directory = self.reference / "EFI" / folder
            directory.mkdir(parents=True)
            for i in range(4):
                (directory / f"loader{i}.EFI").write_bytes(f"A-{folder}-{i}".encode())
            (directory / "notes.txt").write_bytes(b"ignored")
        shutil.copytree(self.reference, self.snapshot)

    def compare(self):
        with redirect_stdout(io.StringIO()):
            code = compare_exports(CLI, self.work, self.work, validate=True)
        out, = self.work.glob("restore-*")
        return code, out

    def test_guest_export_preserves_original_files(self):
        def contents(root):
            return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}

        before = contents(self.reference)
        code, out = self.compare()
        report = json.loads((out / "validation.json").read_bytes())
        self.assertEqual(code, 0, [r for r in report["cases"] if not r["passed"]])
        self.assertEqual(report["mode"], "guest-export")
        self.assertEqual(report["baseline_files"], 8)
        self.assertEqual(len(report["cases"]), 11)
        self.assertEqual(report["counts"], {
            "expected_changes": 8, "expected_matches": 73, "expected_unknown": 9,
            "misses": 0, "false_alarms": 0,
        })
        manifest = (out / "baseline.json").read_bytes()
        self.assertEqual(hashlib.sha256(manifest).hexdigest(), report["manifest_sha256"])
        self.assertEqual(manifest, (self.work / "baseline.json").read_bytes())
        self.assertEqual(contents(self.reference), before)
        self.assertEqual(contents(self.snapshot), before)
        self.assertFalse(list(self.work.glob("bw-*")))

    def test_initial_difference_stops_validation(self):
        changed = self.snapshot / "EFI/BOOT/loader1.EFI"
        changed.write_bytes(b"existing difference")
        code, out = self.compare()
        self.assertEqual(code, 1)
        self.assertTrue((out / "scan.json").is_file())
        self.assertFalse((out / "validation.json").exists())
        self.assertEqual(changed.read_bytes(), b"existing difference")

    def test_incomplete_export_stops_validation(self):
        (self.snapshot / "\u0394").mkdir()
        code, out = self.compare()
        self.assertEqual(code, 2)
        scan = json.loads((out / "scan.json").read_bytes())
        self.assertEqual(scan["coverage"], "incomplete")
        self.assertFalse((out / "validation.json").exists())

    def test_reserved_name_is_rejected(self):
        for root in (self.reference, self.snapshot):
            (root / "bw-validate.EFI").write_bytes(b"reserved")
        with self.assertRaisesRegex(ValueError, "Reserved validation name"):
            self.compare()

    def test_needs_two_nonempty_files(self):
        for root in (self.reference, self.snapshot):
            for path in sorted(root.rglob("*.EFI"))[1:]:
                path.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "two nonempty EFI files"):
            self.compare()


class ValidationTests(unittest.TestCase):
    def test_scanner_on_inert_fixtures(self):
        report = validate(CLI)
        self.assertTrue(report["passed"], [r for r in report["cases"] if not r["passed"]])
        self.assertEqual(len(report["cases"]), 11)
        self.assertEqual(report["counts"], {
            "expected_changes": 8, "expected_matches": 13, "expected_unknown": 3,
            "misses": 0, "false_alarms": 0,
        })

    def test_distinct_case_colliding_directories_are_ambiguous(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "EFI").mkdir()
            if (root / "efi").exists():
                self.skipTest("Requires a case-sensitive filesystem")
        files = {BOOT.lower(): ORIGINAL[BOOT], LOADER: ORIGINAL[LOADER]}
        expected = {path: "UNKNOWN" for path in MATCHES}
        with patch("validate.fixtures", return_value=[("collision", files, expected, 2)]):
            report = validate(CLI)
        self.assertTrue(report["passed"], report["cases"])

    def test_alert_on_wrong_path_counts_both_errors(self):
        report = {"coverage": "complete", "errors": [], "findings": [
            {"path": "A.EFI", "verdict": "MATCH"},
            {"path": "B.EFI", "verdict": "CHANGED"},
        ]}
        result = assess({"a.efi": "CHANGED", "b.efi": "MATCH"}, 1, report, 1)
        self.assertFalse(result["passed"])
        self.assertEqual(result["misses"], ["a.efi"])
        self.assertEqual(result["false_alarms"], ["b.efi"])

    def test_wrong_category_fails_even_with_correct_alert_path(self):
        report = {"coverage": "complete", "errors": [],
                  "findings": [{"path": "a.efi", "verdict": "ADDED"}]}
        result = assess({"a.efi": "CHANGED"}, 1, report, 1)
        self.assertFalse(result["passed"])
        self.assertEqual(result["misses"], [])
        self.assertEqual(result["false_alarms"], [])

    def test_missing_claim_under_incomplete_coverage_is_a_false_alarm(self):
        report = {"coverage": "incomplete", "errors": ["not readable"],
                  "findings": [{"path": "a.efi", "verdict": "MISSING"}]}
        result = assess({"a.efi": "UNKNOWN"}, 2, report, 2)
        self.assertFalse(result["passed"])
        self.assertEqual(result["false_alarms"], ["a.efi"])

    def test_duplicate_paths_and_inconsistent_status_fail(self):
        expected = {"a.efi": "MATCH"}
        entry = {"path": "a.efi", "verdict": "MATCH"}
        report = {"coverage": "complete", "errors": [], "findings": [entry]}
        self.assertFalse(assess(expected, 0, report, 1)["passed"])
        for override in ({"coverage": "incomplete"}, {"errors": ["read error"]},
                         {"findings": [entry, dict(entry, path="A.EFI")]}):
            self.assertFalse(assess(expected, 0, {**report, **override}, 0)["passed"])


if __name__ == "__main__":
    unittest.main()
