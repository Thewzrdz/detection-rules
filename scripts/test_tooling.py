#!/usr/bin/env python3
"""Unit tests for the helper scripts (not for the rules; those are in run_tests.py).

Usage: python -m unittest discover -s scripts -p "test_*.py"
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_references  # noqa: E402
import run_tests  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


class CheckReferencesSchemeTest(unittest.TestCase):
    def test_https_is_allowed(self):
        self.assertTrue(check_references.is_allowed_url("https://attack.mitre.org/techniques/T1003/001/"))

    def test_other_schemes_are_refused(self):
        for url in ("file:///etc/passwd", "http://example.com/", "ftp://example.com/x", "C:/Windows/win.ini",
                    "https:///no-host"):
            with self.subTest(url=url):
                self.assertFalse(check_references.is_allowed_url(url))


class RunTestsColumnNameTest(unittest.TestCase):
    """Event keys become SQLite column names. A key with a double quote must not break or change the SQL."""

    def test_quote_in_field_name(self):
        rule = ROOT / "rules" / "windows" / "win_security_log_cleared.yml"
        pos = [{"EventID": 1102, "Provider_Name": "Microsoft-Windows-Eventlog", 'odd"name': "x"}]
        neg = [{"EventID": 104, "Provider_Name": "Microsoft-Windows-Eventlog", 'x" TEXT); DROP TABLE logs; --': "y"}]
        _, matched = run_tests.evaluate(rule, pos, neg)
        self.assertEqual(matched, {0})

    def test_quote_ident(self):
        self.assertEqual(run_tests.quote_ident('a"b'), '"a""b"')


if __name__ == "__main__":
    unittest.main()
