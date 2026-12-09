#!/usr/bin/env python3
"""Unit tests for the helper scripts (not for the rules; those are in run_tests.py).

Usage: python -m unittest discover -s scripts -p "test_*.py"
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_references  # noqa: E402


class CheckReferencesSchemeTest(unittest.TestCase):
    def test_https_is_allowed(self):
        self.assertTrue(check_references.is_allowed_url("https://attack.mitre.org/techniques/T1003/001/"))

    def test_other_schemes_are_refused(self):
        for url in ("file:///etc/passwd", "http://example.com/", "ftp://example.com/x", "C:/Windows/win.ini",
                    "https:///no-host"):
            with self.subTest(url=url):
                self.assertFalse(check_references.is_allowed_url(url))


if __name__ == "__main__":
    unittest.main()
