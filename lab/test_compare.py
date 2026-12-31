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
            code, clean = scan(CLI, snapshot, manifest, ("--manifest-sha256", pin), "demo",
                               collected, work / "scan.json")
            self.assertEqual(code, 0)
            self.assertEqual(verify_changes(CLI, work, manifest, pin, collected, work, clean), 0)

            for name, version in (("update", "lab-update"), ("rollback", "demo")):
                report = json.loads((work / f"{name}.json").read_bytes())
                self.assertEqual(report["baseline"], version)
                self.assertEqual([f["verdict"] for f in report["findings"]], ["MATCH"] * 3)
            rejected = json.loads((work / "wrong-version.json").read_bytes())
            self.assertEqual(rejected["findings"], [])
            self.assertEqual(rejected["errors"], ["manifest digest mismatch"])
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


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        work = Path(tmp.name)
        self.manifest = work / "v1.json"
        self.catalog = work / "approvals.json"
        self.candidate = work / "v2.json"
        root = work / "copy"
        root.mkdir()
        (root / "demo.efi").write_bytes(b"fixture")
        for path, version in ((self.manifest, "v1"), (self.candidate, "v2")):
            path.write_bytes(subprocess.check_output([CLI, "inventory", "--root", root,
                                                      "--id", version]))
        self.pin = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        self.entry = {"id": "v1", "manifest_sha256": self.pin}
        self.write_catalog([self.entry])

    def write_catalog(self, entries, schema=1):
        data = json.dumps({"schema": schema, "baselines": entries}).encode()
        self.catalog.write_bytes(data)
        self.digest = hashlib.sha256(data).hexdigest()

    def invoke(self, *args):
        return subprocess.run([CLI, "review", "--manifest", self.manifest, "--candidate",
                               self.candidate, *args], capture_output=True, timeout=10)

    def check_review(self, error=None, selected="v1"):
        result = self.invoke("--approvals", self.catalog, "--approvals-sha256", self.digest,
                             "--baseline-id", selected)
        self.assertEqual(result.returncode, 2 if error else 0, result.stdout or result.stderr)
        report = json.loads(result.stdout)
        if error:
            self.assertEqual(report["coverage"], "incomplete")
            self.assertEqual(report["findings"], [])
            self.assertIn(error, report["errors"][0])
        else:
            self.assertEqual(report["baseline"], selected)
            self.assertEqual(report["manifest_sha256"].lower(), self.pin)
            self.assertEqual(report["approvals_sha256"], self.digest)
            self.assertEqual(report["candidate"], "v2")

    def test_select_by_exact_id(self):
        self.write_catalog([{"id": "another", "manifest_sha256": "0" * 64},
                            {"id": "v1", "manifest_sha256": self.pin.upper()}])
        self.check_review()
        self.check_review("not approved", "V1")

    def test_removed_id_cannot_be_selected(self):
        self.write_catalog([{"id": "v2", "manifest_sha256": "0" * 64}])
        self.check_review("not approved")

    def test_catalog_verified_before_manifest_or_candidate(self):
        self.catalog.write_bytes(self.catalog.read_bytes() + b"\n")
        self.manifest.unlink()
        self.candidate.unlink()
        self.check_review("approval catalog digest mismatch")

    def test_manifest_id_must_match_even_with_valid_digest(self):
        self.write_catalog([{"id": "v2", "manifest_sha256": self.pin}])
        self.check_review("manifest ID differs", "v2")

    def test_entire_catalog_must_be_valid(self):
        for extra, error in ((self.entry, "duplicate"), (dict(self.entry, id=" "), "invalid"),
                             ({"id": "v2", "manifest_sha256": "g" * 64}, "invalid"),
                             (dict(self.entry, path="a.json"), "invalid")):
            with self.subTest(extra=extra):
                self.write_catalog([self.entry, extra])
                self.check_review(error)
        self.write_catalog([])
        self.check_review("empty approval catalog")
        self.write_catalog([self.entry], schema=2)
        self.check_review("invalid or empty")

    def test_catalog_size_limit(self):
        self.catalog.write_bytes(b" " * (1024 * 1024 + 1))
        self.check_review("exceeds 1 MiB")

    def test_incomplete_or_conflicting_options(self):
        direct = ("--manifest-sha256", self.pin)
        catalog = ("--approvals", self.catalog)
        digest = ("--approvals-sha256", self.digest)
        version = ("--baseline-id", "v1")
        for args in ((), catalog + digest, catalog + version, version + digest,
                     direct + catalog + digest + version, direct + version, direct + digest):
            with self.subTest(args=args):
                result = self.invoke(*args)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(result.stdout)
                self.assertIn(b"Usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
