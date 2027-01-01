import io
import json
import shutil
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import audit
import triage
from binaries import scanner_for_tests
from compare import compare_exports
from pe_fixture import fixture


CLI = scanner_for_tests()


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)


class AuditTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.reference = self.work / "reference"
        self.snapshot = self.work / "snapshot"
        self.reference.mkdir()
        (self.reference / "A.efi").write_bytes(fixture())
        (self.reference / "B.efi").write_bytes(fixture(plus=False))
        shutil.copytree(self.reference, self.snapshot)

    def compare(self, code, validate=False):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(compare_exports(CLI, self.work, self.work, validate=validate, inspect=True), code)
        out, = self.work.glob("restore-*")
        summary = json.loads((out / "audit.json").read_bytes())
        self.assertEqual(summary["scan_sha256"], audit.sha((out / "scan.json").read_bytes()))
        self.assertEqual(summary["previous_sha256"], audit.sha((out / "reference.json").read_bytes()))
        return out, summary

    def test_guest_full_run_and_html(self):
        out, summary = self.compare(0, validate=True)
        self.assertEqual(summary["status"], "MATCH")
        self.assertEqual(summary["counts"]["MATCH"], 2)
        self.assertEqual(triage.review(out)["priority_counts"]["NONE"], 2)
        self.assertTrue(all(row["delta"] == "SAME" for row in summary["rows"]))
        self.assertTrue(json.loads((out / "validation.json").read_bytes())["passed"])
        parser = Tags()
        parser.feed((out / "report.html").read_text(encoding="utf-8"))
        self.assertEqual(parser.tags.count("details"), 2)
        self.assertEqual(parser.tags.count("table"), 2)
        self.assertNotIn("script", parser.tags)

    def test_guest_change_and_disappearance(self):
        changed = fixture()
        changed[515] ^= 1
        (self.snapshot / "A.efi").write_bytes(changed)
        (self.snapshot / "B.efi").unlink()
        (self.snapshot / "C.efi").write_bytes(fixture())
        out, summary = self.compare(1, validate=True)
        self.assertEqual(summary["counts"]["REVIEW"], 3)
        self.assertFalse((out / "validation.json").exists())
        first, second, third = summary["rows"]
        self.assertEqual([row["priority"] for row in summary["rows"]], ["HIGH", "NORMAL", "NORMAL"])
        self.assertIn("executable section", first["priority_reasons"][0])
        self.assertEqual([row["delta"] for row in summary["rows"]],
                         ["CHANGED", "DISAPPEARED", "APPEARED"])
        self.assertEqual(second["verdict"], "MISSING")
        self.assertEqual(third["verdict"], "ADDED")
        section, = first["sections"]
        self.assertNotEqual(section["before"]["sha256"], section["after"]["sha256"])
        self.assertIn("Section differences by slot", (out / "report.html").read_text(encoding="utf-8"))

    def test_partial_never_infers_disappearance(self):
        (self.snapshot / "B.efi").unlink()
        (self.snapshot / "\u0394").mkdir()
        _, summary = self.compare(2)
        self.assertEqual(summary["status"], "INCOMPLETE")
        self.assertEqual(summary["rows"][0]["verdict"], "UNKNOWN")
        self.assertEqual(summary["rows"][0]["delta"], "UNKNOWN")
        self.assertEqual(summary["rows"][0]["priority"], "GAP")

    def test_change_with_incomplete_parsing_keeps_both_signals(self):
        (self.snapshot / "B.efi").write_bytes(b"bad format")
        out, _ = self.compare(2)
        review = triage.review(out)
        self.assertEqual(review["status"], "INCOMPLETE")
        first = review["rows"][0]
        self.assertEqual((first["priority"], first["verdict"]), ("HIGH", "CHANGED"))
        self.assertIn("incomplete", first["priority_reasons"][0])

    def test_rebuilds_priorities_from_old_scans_and_rejects_mixed_files(self):
        (self.snapshot / "B.efi").write_bytes(fixture(flags=0xe0000020))
        out, summary = self.compare(1)
        self.assertEqual(triage.latest(self.work), out)
        summary.pop("priority_counts")
        for row in summary["rows"]:
            row.pop("priority")
            row.pop("priority_reasons")
        (out / "audit.json").write_text(json.dumps(summary), encoding="utf-8")
        before = {path: path.read_bytes() for path in out.iterdir()}
        review = triage.review(out)
        self.assertEqual(review["rows"][0]["path"], "B.efi")
        self.assertEqual(review["rows"][0]["priority"], "HIGH")
        self.assertEqual(before, {path: path.read_bytes() for path in out.iterdir()})
        for name in ("scan.json", "reference.json"):
            path = out / name
            path.write_bytes(before[path] + b" ")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                triage.review(out)
            path.write_bytes(before[path])

    def test_review_is_preserved_when_fixtures_pass(self):
        for root in (self.reference, self.snapshot):
            (root / "B.efi").write_bytes(fixture(flags=0xe0000020))
        out, summary = self.compare(1, validate=True)
        self.assertTrue(json.loads((out / "validation.json").read_bytes())["passed"])
        self.assertEqual(summary["status"], "REVIEW")
        self.assertEqual(summary["rows"][0]["verdict"], "MATCH")
        self.assertIn("WRITABLE_EXECUTABLE_SECTION", summary["rows"][0]["warnings"])

    def test_history_and_report_escaping(self):
        raw = subprocess.check_output([CLI, "inventory", "--root", self.reference,
                                       "--id", "<script>sample</script>"])
        manifest = self.work / "approved.json"
        manifest.write_bytes(raw)

        def run(name, extra=()):
            folder = self.work / name
            args = ["audit.py", "--reports", str(folder), "--source", "lab & <b>test</b>",
                    "--root", str(self.snapshot), "--collected-at", "2027-01-01",
                    "--manifest", str(manifest), "--manifest-sha256", audit.sha(raw), *extra]
            with patch.object(audit, "RELEASE", CLI), patch.object(sys, "argv", args), redirect_stdout(io.StringIO()):
                code = audit.main()
            out, = folder.glob("audit-*")
            return code, out

        extra = self.snapshot / "extra.efi"
        extra.write_bytes(fixture())
        code, first = run("first")
        self.assertEqual(code, 1)
        prior = first / "scan.json"
        pin = audit.sha(prior.read_bytes())
        extra.unlink()
        code, second = run("second", ["--previous", str(prior), "--previous-sha256", pin])
        self.assertEqual(code, 0)
        html = (second / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;sample", html)
        self.assertIn("lab &amp; &lt;b&gt;", html)
        self.assertIn("CLEARED", html)
        self.assertEqual(pin, audit.sha(prior.read_bytes()))
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            run("bad", ["--previous", str(prior), "--previous-sha256", "0" * 64])
        self.assertFalse((self.work / "bad").exists())

    def test_rejects_mismatched_comparisons(self):
        out, _ = self.compare(0)
        report = json.loads((out / "scan.json").read_bytes())
        for field in ("manifest_sha256", "source"):
            with self.assertRaises(ValueError):
                audit.summarize(report, dict(report, **{field: "different"}))
        report["inspection"]["files"][0]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "digests disagree"):
            audit.summarize(report)


if __name__ == "__main__":
    unittest.main()
