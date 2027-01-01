import json
import os
import unittest
from unittest.mock import patch

from binaries import DEBUG, RELEASE, scanner_for_tests
from check_release import verify_artifact


class ReleaseTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
