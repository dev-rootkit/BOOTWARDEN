import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch


def compare(expected: Path, observed: Path) -> str:
    try:
        baseline = hashlib.sha256(expected.read_bytes()).digest()
        current = hashlib.sha256(observed.read_bytes()).digest()
    except OSError:
        return "UNKNOWN"
    return "MATCH" if baseline == current else "CHANGED"


class FixtureTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        relative = Path("EFI") / "demo" / "loader.efi"
        self.expected = Path(temp.name) / "baseline" / relative
        self.observed = Path(temp.name) / "snapshot" / relative
        for path in (self.expected, self.observed):
            path.parent.mkdir(parents=True)
            path.write_bytes(b"fixture-0")

    def test_match(self):
        self.assertEqual(compare(self.expected, self.observed), "MATCH")

    def test_one_byte_changed(self):
        self.observed.write_bytes(b"fixture-1")
        self.assertEqual(compare(self.expected, self.observed), "CHANGED")

    def test_unreadable_snapshot(self):
        with patch.object(Path, "read_bytes", side_effect=[b"fixture-0", PermissionError()]):
            self.assertEqual(compare(self.expected, self.observed), "UNKNOWN")

    def test_missing_baseline(self):
        self.expected.unlink()
        self.assertEqual(compare(self.expected, self.observed), "UNKNOWN")


if __name__ == "__main__":
    unittest.main(verbosity=2)
