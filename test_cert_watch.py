#!/usr/bin/env python3
"""Tests for the pure parsers in cert_watch.py. Run: python3 -m unittest test_cert_watch"""
import io
import sys
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import cert_watch
from cert_watch import parse_identities, parse_enddate, status

A = "A" * 40
B = "B" * 40
FIND_IDENTITY = f'''Policy: Code Signing
  Matching identities
  1) {A} "Apple Development: Jane (ABC123)"
  2) {B} "Apple Distribution: Acme (XYZ789)" (CSSMERR_TP_CERT_EXPIRED)
     2 identities found

  Valid identities only
  1) {A} "Apple Development: Jane (ABC123)"
     1 valid identities found
'''


class ParseIdentities(unittest.TestCase):
    def test_keeps_expired_and_dedupes_valid(self):
        self.assertEqual(parse_identities(FIND_IDENTITY), [
            ("Apple Development: Jane (ABC123)", A),
            ("Apple Distribution: Acme (XYZ789)", B),
        ])

    def test_empty(self):
        self.assertEqual(parse_identities("     0 identities found\n"), [])


class ParseEnddate(unittest.TestCase):
    def test_single_digit_day(self):
        self.assertEqual(parse_enddate("notAfter=Jun  1 12:00:00 2027 GMT\n"),
                         datetime(2027, 6, 1, 12, tzinfo=timezone.utc))

    def test_garbage(self):
        self.assertIsNone(parse_enddate("unable to load certificate"))
        self.assertIsNone(parse_enddate("notAfter=not a date"))


class Status(unittest.TestCase):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def test_expired_soon_ok(self):
        self.assertEqual(status(datetime(2025, 12, 1, tzinfo=timezone.utc), self.now, 30)[1], "EXPIRED")
        self.assertEqual(status(datetime(2026, 1, 11, tzinfo=timezone.utc), self.now, 30)[1], "10d left")


class IdentityListing(unittest.TestCase):
    def test_prints_expiry_and_cleans_names(self):
        ids = [("Dev\x1b[2J", A), ("Dist", B)]
        exp = {A: datetime(2000, 1, 1, tzinfo=timezone.utc), B: None}
        out = io.StringIO()
        with mock.patch.object(cert_watch, "identities", return_value=ids), \
                mock.patch.object(cert_watch, "cert_expiry", lambda name, sha1: exp[sha1]), \
                mock.patch.object(cert_watch, "PROFILES", Path("/nonexistent")), \
                mock.patch.object(sys, "argv", ["cert_watch.py"]), redirect_stdout(out):
            cert_watch.main()
        text = out.getvalue()
        self.assertIn("EXPIRED", text)
        self.assertIn("Dev?[2J", text)
        self.assertNotIn("\x1b[2J", text)
        self.assertRegex(text, r"unknown.*Dist")


if __name__ == "__main__":
    unittest.main()
