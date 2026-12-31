import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from verify_pcr import verify_saved


CLI = Path(__file__).resolve().parents[1] / "target/debug/bootwarden"
if sys.platform == "win32":
    CLI = CLI.with_suffix(".exe")


def spec_id():
    spec = b"Spec ID Event03\0" + pack("<IBBBBIHHHHB", 0, 0, 2, 0, 2, 2, 4, 20, 11, 32, 0)
    return pack("<II20sI", 0, 3, bytes(20), len(spec)) + spec


def event(index, digests, kind=1):
    payload = b"private fixture payload"
    records = b"".join(pack("<H", bank) + digest for bank, digest in digests)
    return pack("<III", index, kind, len(digests)) + records + pack("<I", len(payload)) + payload


def register(*digests):
    value = bytes(32)
    for digest in digests:
        value = hashlib.sha256(value + digest).digest()
    return value.hex()


class OfflinePcrTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.log = self.root / "binary_bios_measurements"
        self.pcr4 = self.root / "pcr4.sha256"
        self.pcr7 = self.root / "pcr7.sha256"
        self.a, self.b, self.c = (bytes([n]) * 32 for n in (1, 2, 3))
        self.events = (event(4, [(4, bytes(20)), (11, self.a)])
                       + event(4, [(11, self.c)], kind=3)
                       + event(7, [(11, self.b)])
                       + event(4, [(11, self.c)]))
        self.log.write_bytes(spec_id() + self.events)
        self.pcr4.write_text(register(self.a, self.c).upper() + "\n", encoding="ascii")
        self.pcr7.write_text(register(self.b), encoding="ascii")

    def check_report(self, code, verdict4, verdict7):
        result = subprocess.run([CLI, "pcr", "--offline", self.root], capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=10)
        self.assertEqual(result.returncode, code, result.stdout or result.stderr)
        self.assertNotIn(b"private fixture payload", result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["component"], "BW-PCR")
        self.assertEqual(report["log_source"], "offline")
        self.assertIsNone(report["interfaces"])
        self.assertEqual(report["coverage"], "incomplete" if code == 2 else "complete")
        self.assertEqual([(c["pcr"], c["verdict"]) for c in report["checks"]],
                         [(4, verdict4), (7, verdict7)])
        return report

    def test_interleaved_banks_and_no_action(self):
        before = {p.name: p.read_bytes() for p in self.root.iterdir()}
        report = self.check_report(0, "MATCH", "MATCH")
        self.assertIsNone(report["log_error"])
        self.assertEqual([c["extensions"] for c in report["checks"]], [2, 1])
        self.assertEqual([c["missing_sha256"] for c in report["checks"]], [0, 0])
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_wrong_extension_order(self):
        self.pcr4.write_text(register(self.c, self.a), encoding="ascii")
        self.check_report(1, "MISMATCH", "MATCH")

    def test_lab_copy_matches_only_the_same_measurements(self):
        checks = self.check_report(0, "MATCH", "MATCH")["checks"]
        bank = self.root / "bank"
        bank.mkdir()
        (bank / "4").write_bytes(self.pcr4.read_bytes())
        (bank / "7").write_bytes(self.pcr7.read_bytes())
        verify_saved(CLI, bank, self.log.read_bytes(), checks)
        (bank / "7").write_text(register(self.c), encoding="ascii")
        with self.assertRaisesRegex(ValueError, "MISMATCH"):
            verify_saved(CLI, bank, self.log.read_bytes(), checks)

    def test_log_stdin_still_reports_host_interfaces(self):
        result = subprocess.run([CLI, "pcr", "--log-stdin"], input=b"", capture_output=True,
                                timeout=10)
        self.assertEqual(result.returncode, 2)
        report = json.loads(result.stdout)
        self.assertEqual(report["log_source"], "stdin")
        self.assertIn("tpm0", report["interfaces"])
        self.assertIn("empty event log", report["log_error"])

    def test_missing_digest_only_affects_one_register(self):
        gap = event(7, [(4, bytes(20))])
        self.log.write_bytes(spec_id() + self.events + gap + gap)
        report = self.check_report(2, "MATCH", "UNKNOWN")
        self.assertEqual(report["checks"][1]["missing_sha256"], 2)
        self.assertTrue(report["checks"][1]["pcr_read"])

    def test_missing_register_preserves_other_mismatch(self):
        self.pcr4.unlink()
        self.pcr7.write_text(register(self.c), encoding="ascii")
        report = self.check_report(2, "UNKNOWN", "MISMATCH")
        self.assertFalse(report["checks"][0]["pcr_read"])
        self.assertIn("pcr4.sha256", report["checks"][0]["read_error"])

    def test_no_extending_events(self):
        self.log.write_bytes(spec_id() + event(7, [(11, self.b)]))
        report = self.check_report(2, "UNKNOWN", "MATCH")
        self.assertEqual(report["checks"][0]["extensions"], 0)
        self.assertEqual(report["checks"][0]["missing_sha256"], 0)

    def test_invalid_register(self):
        for data in (b"z" * 64, b"0" * 63, b"0" * 64 + b" " * 65, b"\xff"):
            with self.subTest(length=len(data)):
                self.pcr7.write_bytes(data)
                report = self.check_report(2, "MATCH", "UNKNOWN")
                self.assertFalse(report["checks"][1]["pcr_read"])

    def test_invalid_log(self):
        for data in (b"", spec_id() + self.events[:-1],
                     spec_id() + event(4, [(11, self.a), (11, self.c)])):
            with self.subTest(length=len(data)):
                self.log.write_bytes(data)
                report = self.check_report(2, "UNKNOWN", "UNKNOWN")
                self.assertTrue(report["log_error"])
                self.assertTrue(all(c["pcr_read"] for c in report["checks"]))

    def test_missing_log_does_not_use_local_tpm(self):
        self.log.unlink()
        report = self.check_report(2, "UNKNOWN", "UNKNOWN")
        self.assertIn("binary_bios_measurements", report["log_error"])

    def test_conflicting_inputs(self):
        result = subprocess.run([CLI, "pcr", "--offline", self.root, "--log-stdin"],
                                input=b"", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"--log-stdin", result.stderr)
        self.assertIn(b"--offline", result.stderr)


if __name__ == "__main__":
    unittest.main()
