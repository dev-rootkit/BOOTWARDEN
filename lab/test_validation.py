import sys
import unittest
from pathlib import Path

from validate import assess, validate


class ValidationTests(unittest.TestCase):
    def test_scanner_on_inert_fixtures(self):
        cli = Path(__file__).resolve().parents[1] / "target/debug/bootwarden"
        if sys.platform == "win32":
            cli = cli.with_suffix(".exe")
        report = validate(cli)
        self.assertTrue(report["passed"], [r for r in report["cases"] if not r["passed"]])
        self.assertEqual(len(report["cases"]), 11)
        self.assertEqual(report["counts"], {
            "expected_changes": 8, "expected_matches": 13, "expected_unknown": 3,
            "misses": 0, "false_alarms": 0,
        })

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
