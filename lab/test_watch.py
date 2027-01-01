import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import audit
from binaries import scanner_for_tests
from pe_fixture import fixture


CLI = scanner_for_tests()


class WatchTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "snap"
        self.root.mkdir()
        self.image = self.root / "sample.efi"
        self.image.write_bytes(fixture())
        self.manifest = self.root.parent / "approved.json"
        raw = subprocess.check_output([CLI, "inventory", "--root", self.root, "--id", "sample"])
        self.manifest.write_bytes(raw)
        self.reports = self.root.parent / "reports"
        self.args = ["audit.py", "--reports", str(self.reports), "--source", "demo <local>",
                     "--root", str(self.root), "--manifest", str(self.manifest),
                     "--manifest-sha256", audit.sha(raw), "--watch", "5", "--runs", "5"]

    def watch(self, on_wait):
        with patch.object(audit, "RELEASE", CLI), patch.object(sys, "argv", self.args), \
                patch("time.sleep", side_effect=on_wait), redirect_stdout(io.StringIO()):
            return audit.main()

    def session(self):
        directory, = self.reports.glob("watch-*")
        lines = (directory / "events.jsonl").read_text(encoding="utf-8").splitlines()
        return directory, [json.loads(line) for line in lines]

    def test_change_recovery_and_deduplication(self):
        changes = iter([None, fixture(flags=0xe0000020), None, fixture()])

        def update(seconds):
            self.assertEqual(seconds, 5)
            data = next(changes)
            if data:
                self.image.write_bytes(data)

        self.assertEqual(self.watch(update), 1)
        directory, events = self.session()
        self.assertEqual([e["event"] for e in events],
                         ["INITIAL", "UNCHANGED", "CHANGED", "UNCHANGED", "RECOVERED"])
        self.assertEqual([e["exit"] for e in events], [0, 0, 1, 1, 0])
        self.assertEqual(len(list(directory.glob("sample-*"))), 3)
        html = (directory / "index.html").read_text(encoding="utf-8")
        self.assertIn("demo &lt;local&gt;", html)
        self.assertNotIn("<local>", html)
        for event in events:
            sample = directory / event["directory"]
            self.assertIn(f'{sample.name}/report.html', html)
            self.assertEqual(audit.sha((sample / "scan.json").read_bytes()), event["retained_scan_sha256"])
        last = json.loads((directory / events[-1]["directory"] / "audit.json").read_bytes())
        self.assertEqual(last["previous_sha256"], events[2]["retained_scan_sha256"])
        self.assertEqual(last["rows"][0]["delta"], "CHANGED")
        self.assertEqual(last["rows"][0]["verdict"], "MATCH")

    def test_temporary_loss_keeps_worst_status(self):
        self.args[-1] = "3"

        def update(_):
            if self.image.exists():
                self.image.unlink()
            else:
                self.image.write_bytes(fixture())

        self.assertEqual(self.watch(update), 2)
        _, events = self.session()
        self.assertEqual([e["status"] for e in events], ["MATCH", "INCOMPLETE", "MATCH"])

    def test_manifest_mismatch_stops_session(self):
        with self.assertRaisesRegex(ValueError, "Scan rejected"):
            self.watch(lambda _: self.manifest.write_bytes(b"{}"))
        directory, events = self.session()
        self.assertEqual([e["event"] for e in events], ["INITIAL", "STOPPED"])
        self.assertTrue((directory / events[-1]["report"]).is_file())

    def catalog_options(self, minimum):
        catalog = self.root.parent / "catalog.json"
        data = {"schema": 2, "generation": 5, "baselines": [
            {"id": "sample", "manifest_sha256": audit.sha(self.manifest.read_bytes())}]}
        catalog.write_text(json.dumps(data), encoding="utf-8")
        start = self.args.index("--manifest-sha256")
        self.args[start:start + 2] = ["--approvals", str(catalog), "--approvals-sha256",
                                      audit.sha(catalog.read_bytes()), "--baseline-id", "sample",
                                      "--min-catalog-generation", str(minimum)]
        return catalog

    def test_rejects_stale_catalog_before_reading_snapshot(self):
        self.catalog_options(6)
        with self.assertRaisesRegex(ValueError, "Scan rejected"):
            self.watch(lambda _: self.fail("unexpected second scan"))
        directory, events = self.session()
        self.assertEqual(len(events), 1)
        rejected = json.loads((directory / events[0]["report"]).read_bytes())
        self.assertEqual(rejected["findings"], [])
        self.assertIn("below minimum", rejected["errors"][0])

    def test_rechecks_approval_on_each_observation(self):
        catalog = self.catalog_options(5)
        with self.assertRaisesRegex(ValueError, "Scan rejected"):
            self.watch(lambda _: catalog.write_bytes(b"{}"))
        directory, events = self.session()
        self.assertEqual([e["event"] for e in events], ["INITIAL", "STOPPED"])
        first = json.loads((directory / events[0]["directory"] / "scan.json").read_bytes())
        self.assertEqual(first["catalog_generation"], 5)
        self.assertEqual(first["min_catalog_generation"], 5)
        rejected = json.loads((directory / events[1]["report"]).read_bytes())
        self.assertIn("catalog digest mismatch", rejected["errors"][0])

    def test_bad_arguments_write_nothing(self):
        for extra in (["--runs", "0"], ["--watch", "0"], ["--reports", str(self.root)]):
            with self.subTest(extra=extra), patch.object(sys, "argv", self.args + extra), \
                    redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                audit.main()
            self.assertEqual(exc.exception.code, 2)
        self.assertFalse(self.reports.exists())


if __name__ == "__main__":
    unittest.main()
