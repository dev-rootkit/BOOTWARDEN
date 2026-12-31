import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from compare import scan, verify_changes

CLI = Path(__file__).resolve().parents[1] / "target/debug/bootwarden"
if sys.platform == "win32":
    CLI = CLI.with_suffix(".exe")


class ExerciseTests(unittest.TestCase):
    def test_partial_coverage_preserves_known_changes(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            snapshot = work / "snapshot"
            boot = snapshot / "EFI" / "Boot"
            boot.mkdir(parents=True)
            original = {"A.EFI": b"a", "B.efi": b"b", "C.efi": b"c"}
            for name, data in original.items():
                (boot / name).write_bytes(data)

            manifest = work / "baseline.json"
            raw = subprocess.check_output([CLI, "inventory", "--root", snapshot, "--id", "demo"])
            manifest.write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            collected = "2026-01-01T00:00:00Z"
            code, clean = scan(CLI, snapshot, manifest, pin, "demo", collected, work / "scan.json")
            self.assertEqual(code, 0)
            self.assertEqual(verify_changes(CLI, work, manifest, pin, collected, work, clean), 0)

            partial = json.loads((work / "incomplete.json").read_bytes())
            self.assertEqual({f["path"]: f["verdict"] for f in partial["findings"]}, {
                "EFI/Boot/A.EFI": "CHANGED",
                "EFI/Boot/B.efi": "UNKNOWN",
                "EFI/Boot/C.efi": "MATCH",
                "BW-LAB-ADDED.efi": "ADDED",
            })
            self.assertEqual({p.name: p.read_bytes() for p in boot.iterdir()}, original)
            self.assertEqual(manifest.read_bytes(), raw)


class ReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work / "snapshot"
        self.root.mkdir()
        for name in ("a.efi", "b.efi", "c.efi"):
            (self.root / name).write_bytes(b"old")
        self.baseline = self.work / "v1.json"
        self.candidate = self.work / "v2.json"
        self.old = self.inventory("v1")
        self.baseline.write_bytes(self.old)
        self.pin = hashlib.sha256(self.old).hexdigest()

    def inventory(self, version):
        return subprocess.check_output([CLI, "inventory", "--root", self.root, "--id", version])

    def invoke(self, code, command, manifest, pin, *args):
        result = subprocess.run([CLI, command, "--manifest", manifest,
                                 "--manifest-sha256", pin, *args], stdout=subprocess.PIPE)
        self.assertEqual(result.returncode, code, result.stdout)
        report = json.loads(result.stdout)
        if code == 2:
            self.assertEqual(report["coverage"], "incomplete")
            self.assertTrue(report["errors"])
            self.assertEqual(report["findings"], [])
        else:
            self.assertEqual(report["coverage"], "complete")
            self.assertEqual(report["errors"], [])
        return report

    def review(self, code):
        return self.invoke(code, "review", self.baseline, self.pin, "--candidate", self.candidate)

    def test_update_and_return_to_original_baseline(self):
        (self.root / "a.efi").write_bytes(b"new")
        (self.root / "b.efi").rename(self.root / "d.efi")
        new = self.inventory("v2")
        self.candidate.write_bytes(new)
        new_pin = hashlib.sha256(new).hexdigest()
        report = self.review(1)
        self.assertEqual(report["operation"], "review")
        self.assertEqual((report["baseline"], report["candidate"]), ("v1", "v2"))
        self.assertEqual(report["manifest_sha256"], self.pin)
        self.assertEqual(report["candidate_sha256"], new_pin)
        self.assertEqual([(f["path"], f["verdict"]) for f in report["findings"]], [
            ("a.efi", "CHANGED"), ("b.efi", "MISSING"), ("c.efi", "MATCH"), ("d.efi", "ADDED")
        ])
        args = ("--root", self.root, "--source", "demo", "--collected-at", "2026-01-01T00:00:00Z")
        self.invoke(1, "scan", self.baseline, self.pin, *args)
        self.invoke(0, "scan", self.candidate, new_pin, *args)
        self.invoke(2, "scan", self.candidate, self.pin, *args)
        (self.root / "a.efi").write_bytes(b"old")
        (self.root / "d.efi").rename(self.root / "b.efi")
        self.invoke(0, "scan", self.baseline, self.pin, *args)
        self.assertEqual(self.baseline.read_bytes(), self.old)
        self.assertEqual(self.candidate.read_bytes(), new)

    def test_equivalent_entries_with_different_manifest_bytes(self):
        candidate = json.loads(self.old)
        candidate["id"] = "v2"
        candidate["files"].reverse()
        candidate["files"][0]["path"] = "C.EFI"
        self.candidate.write_bytes(json.dumps(candidate).encode())
        report = self.review(0)
        self.assertNotEqual(report["candidate_sha256"], self.pin)
        self.assertEqual([f["verdict"] for f in report["findings"]], ["MATCH"] * 3)

    def test_pin_checked_before_reading_candidate(self):
        self.baseline.write_bytes(self.old + b"\n")
        self.assertEqual(self.review(2)["errors"], ["manifest digest mismatch"])

    def test_invalid_candidate_and_pinned_manifest(self):
        for path in ("A.EFI", "A.EFI/loader.efi", "../file.efi"):
            with self.subTest(path=path):
                candidate = json.loads(self.old)
                candidate["files"][1]["path"] = path
                raw = json.dumps(candidate).encode()
                self.candidate.write_bytes(raw)
                self.assertTrue(self.review(2)["errors"][0].startswith("candidate:"))
                self.invoke(2, "scan", self.candidate, hashlib.sha256(raw).hexdigest(),
                            "--root", self.root, "--source", "demo", "--collected-at", "2026-01-01T00:00:00Z")


if __name__ == "__main__":
    unittest.main()
