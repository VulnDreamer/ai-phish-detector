"""Tests for the local web UI payload handling (stdlib unittest only)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import web  # noqa: E402


class TestWebPayload(unittest.TestCase):
    def test_page_has_paste_box_and_privacy_note(self):
        self.assertIn('id="text"', web.PAGE)
        self.assertIn("nothing you paste is uploaded", web.PAGE)
        # No external assets: the page must work fully offline.
        self.assertNotIn("http://", web.PAGE.replace("https://paypa1.com", "")
                         .replace("https://meridian-bank-secure-login.com", "")
                         .replace("https://northwindbooks.com", ""))
        self.assertNotIn("<link", web.PAGE)
        self.assertNotIn("src=", web.PAGE)

    def test_phishing_example_matches_cli(self):
        text = (ROOT / "examples" / "phishing_example.txt").read_text(encoding="utf-8")
        status, report = web.check_payload({"text": text})
        self.assertEqual(status, 200)
        self.assertEqual(report["verdict"], "Likely Phishing")
        self.assertEqual(report["score"], 66)
        self.assertEqual(len(report["signals"]), 4)

    def test_legit_example_matches_cli(self):
        text = (ROOT / "examples" / "legit_example.txt").read_text(encoding="utf-8")
        status, report = web.check_payload({"text": text})
        self.assertEqual(status, 200)
        self.assertEqual(report["verdict"], "Safe")
        self.assertEqual(report["score"], 0)

    def test_lookalike_url_matches_cli(self):
        status, report = web.check_payload({"text": "https://paypa1.com/login"})
        self.assertEqual(status, 200)
        self.assertEqual(report["verdict"], "Suspicious")
        self.assertEqual(report["score"], 25)

    def test_empty_and_malformed_payloads_rejected(self):
        self.assertEqual(web.check_payload({"text": "  "})[0], 400)
        self.assertEqual(web.check_payload({})[0], 400)
        self.assertEqual(web.check_payload({"text": 42})[0], 400)
        self.assertEqual(web.check_payload("nope")[0], 400)

    def test_oversized_text_rejected(self):
        status, _ = web.check_payload({"text": "a" * (web.MAX_TEXT_CHARS + 1)})
        self.assertEqual(status, 413)


if __name__ == "__main__":
    unittest.main()
