import hashlib
import json
import subprocess
import unittest
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory

from binaries import scanner_for_tests


CLI = scanner_for_tests()
OPT = 0x98
SECTION = OPT + 240


def fixture(plus=True, flags=0x60000020, subsystem=10, entry=0x1004):
    data = bytearray(1024)
    data[:2] = b"MZ"
    pack_into("<I", data, 60, 128)
    data[128:132] = b"PE\0\0"
    size = 240 if plus else 224
    pack_into("<HH12xHH", data, 132, 0x8664 if plus else 0x14c, 1, size, 2)
    pack_into("<H", data, OPT, 0x20b if plus else 0x10b)
    pack_into("<I", data, OPT + 16, entry)
    if plus:
        pack_into("<Q", data, OPT + 24, 0x140000000)
    else:
        pack_into("<I", data, OPT + 28, 0x400000)
    pack_into("<II", data, OPT + 32, 4096, 512)
    pack_into("<II", data, OPT + 56, 8192, 512)
    pack_into("<H", data, OPT + 68, subsystem)
    pack_into("<I", data, OPT + size - 132, 16)
    pack_into("<8sIIII12xI", data, OPT + size, b".text", 128, 4096, 512, 512, flags)
    data[512:516] = b"test"
    return data


def with_sbat(payload):
    data = fixture()
    data.extend(bytes(512))
    pack_into("<H", data, 134, 2)
    pack_into("<I", data, OPT + 56, 12288)
    pack_into("<8sIIII12xI", data, SECTION + 40, b".sbat", len(payload), 8192, 512, 1024, 0x40000040)
    data[1024:1024 + len(payload)] = payload
    return data


class InspectTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "EFI"
        self.root.mkdir()
        self.file = self.root / "BOOTX64.EFI"
        self.file.write_bytes(fixture())

    def invoke(self, expected, *args):
        proc = subprocess.run([CLI, *args], capture_output=True, timeout=15)
        self.assertEqual(proc.returncode, expected, proc.stderr or proc.stdout)
        return json.loads(proc.stdout)

    def test_file_details_and_summary(self):
        data = self.file.read_bytes()
        record, = self.invoke(0, "inspect", self.file)["files"]
        self.assertEqual(record["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(record["verification"], "NOT_REQUESTED")
        image = record["image"]
        self.assertEqual(image["format"], "PE32+")
        self.assertEqual(image["machine"], "x86_64")
        self.assertEqual(image["entry_offset"], 516)
        self.assertEqual(image["image_base"], "0x140000000")
        self.assertEqual(image["entry_section"], ".text")
        section, = image["sections"]
        self.assertEqual(section["permissions"], "R-X")
        self.assertEqual(section["sha256"], hashlib.sha256(data[512:]).hexdigest())
        brief, = self.invoke(0, "inspect", self.file, "--summary")["files"]
        del image["sections"]
        self.assertEqual(record, brief)

    def test_pe32_driver_directory_and_case(self):
        (self.root / "a.efi").write_bytes(fixture(plus=False, subsystem=11))
        (self.root / "notes.txt").write_bytes(b"ignored")
        report = self.invoke(0, "inspect", self.root)
        self.assertEqual([f["path"] for f in report["files"]], ["a.efi", self.file.name])
        image = report["files"][0]["image"]
        self.assertEqual(image["format"], "PE32")
        self.assertEqual(image["image_base"], "0x400000")
        self.assertEqual(image["subsystem"], "efi_boot_service_driver")

    def test_structure_warnings(self):
        for changes, warning in (
            ({"flags": 0xe0000020}, "WRITABLE_EXECUTABLE_SECTION"),
            ({"flags": 0x40000020}, "ENTRY_NOT_EXECUTABLE"),
            ({"subsystem": 3}, "NON_EFI_SUBSYSTEM"),
            ({"entry": 0x1300}, "ENTRY_OUTSIDE_SECTIONS"),
        ):
            with self.subTest(warning=warning):
                self.file.write_bytes(fixture(**changes))
                report = self.invoke(1, "inspect", self.file)
                self.assertEqual(report["coverage"], "complete")
                self.assertEqual(report["files"][0]["image"]["warnings"], [warning])

    def test_mixed_results_survive_partial_scan(self):
        (self.root / "b.efi").write_bytes(b"MZ")
        (self.root / "c.efi").write_bytes(fixture(flags=0xe0000020))
        report = self.invoke(2, "inspect", self.root)
        self.assertEqual(report["coverage"], "incomplete")
        self.assertEqual(report["counts"], {"total": 3, "ok": 1, "unknown": 1, "review": 1})
        self.assertIn("b.efi", report["errors"][0])

    def test_unsupported_input(self):
        self.invoke(2, "inspect", self.root / "missing.efi")
        self.file.unlink()
        self.invoke(2, "inspect", self.root)
        with self.file.open("wb") as stream:
            stream.truncate(64 * 1024 * 1024 + 1)
        self.assertIn("exceeds", self.invoke(2, "inspect", self.file)["errors"][0])

    def test_invalid_fields(self):
        for offset, field, value in (
            (60, "I", 0xffffffff), (134, "H", 97), (148, "H", 12),
            (OPT, "H", 0), (OPT + 108, "I", 17), (OPT + 60, "I", 120),
            (SECTION + 20, "I", 64), (SECTION + 12, "I", 0xfffffffe),
            (SECTION + 16, "I", 0xffffffff), (OPT + 144, "I", 1024),
        ):
            with self.subTest(offset=offset):
                data = fixture()
                pack_into("<" + field, data, offset, value)
                self.file.write_bytes(data)
                self.assertEqual(self.invoke(2, "inspect", self.file)["counts"]["unknown"], 1)

    def test_table_is_not_signature_validation(self):
        data = fixture()
        pack_into("<II", data, OPT + 144, 1024, 32)
        data.extend(bytes(32))
        pack_into("<IHH", data, 1024, 9, 0x200, 2)
        pack_into("<IHH", data, 1040, 16, 0x200, 1)
        self.file.write_bytes(data)
        record, = self.invoke(0, "inspect", self.file)["files"]
        self.assertEqual(record["image"]["certificates"], {
            "entries": 2, "pkcs7_entries": 1, "offset": 1024, "size": 32})
        self.assertEqual(record["verification"], "NOT_REQUESTED")
        for field, value in ((1040, 0), (1040, 17), (OPT + 144, 512), (OPT + 148, 31)):
            bad = bytearray(data)
            pack_into("<I", bad, field, value)
            self.file.write_bytes(bad)
            self.invoke(2, "inspect", self.file)

    def test_missing_certificate_does_not_pass(self):
        report = self.invoke(2, "inspect", self.file, "--cert", self.root / "missing.pem")
        self.assertIn("certificate", report["errors"][0])

    def test_sbat_policy_and_summary(self):
        self.file.write_bytes(with_sbat(b"sbat,1,format,sbat,1,\nloader,5,Example,package,1.2,\n"))
        args = ["inspect", self.file, "--summary", "--sbat-min"]
        report = self.invoke(0, *args, "loader=5")
        component = report["files"][0]["image"]["sbat"][1]
        self.assertEqual(component["name"], "loader")
        self.assertEqual(component["generation"], 5)
        self.assertEqual(component["minimum"], 5)
        report = self.invoke(1, *args, "loader=6")
        self.assertIn("SBAT_BELOW_MINIMUM", report["files"][0]["image"]["warnings"])
        self.invoke(2, *args, "loader=6", "--sbat-min", "loader=1")
        self.invoke(2, *args, "missing=1")

    def test_unsupported_sbat_preserves_pe_and_digest(self):
        self.file.write_bytes(with_sbat(b"unexpected"))
        report = self.invoke(2, "inspect", self.file)
        record, = report["files"]
        self.assertEqual(record["status"], "UNKNOWN")
        self.assertEqual(record["image"]["entry_section"], ".text")
        self.assertIn("SBAT", record["error"])
        self.assertEqual(record["sha256"], hashlib.sha256(self.file.read_bytes()).hexdigest())

    def test_comparison_and_inspection_use_identical_bytes(self):
        manifest = self.root.parent / "baseline.json"
        raw = subprocess.check_output([CLI, "inventory", "--root", self.root, "--id", "sample"])
        manifest.write_bytes(raw)
        args = ["scan", "--root", self.root, "--manifest", manifest, "--source", "test",
                "--collected-at", "2027-01-01T00:00:00Z", "--manifest-sha256",
                hashlib.sha256(raw).hexdigest(), "--inspect"]
        self.assertEqual(self.invoke(0, *args)["findings"][0]["verdict"], "MATCH")
        self.file.write_bytes(b"unrecognized")
        result = self.invoke(2, *args)
        self.assertEqual(result["coverage"], "incomplete")
        self.assertEqual(result["file_coverage"], "complete")
        self.assertEqual(result["findings"][0]["verdict"], "CHANGED")
        self.assertEqual(result["findings"][0]["observed"]["sha256"],
                         result["inspection"]["files"][0]["sha256"])
        self.file.unlink()
        self.assertEqual(self.invoke(2, *args)["findings"][0]["verdict"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
