import os
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
NAME = "bootwarden.exe" if sys.platform == "win32" else "bootwarden"
RELEASE = ROOT / "target/release" / NAME
DEBUG = ROOT / "target/debug" / NAME


def scanner_for_tests():
    return RELEASE if os.environ.get("BOOTWARDEN_TEST_PROFILE") == "release" else DEBUG
