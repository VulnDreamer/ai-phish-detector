"""Tests for the v1 phishing detector (stdlib unittest only)."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ai_phish_detector.detector import check, verdict_for_score
from ai_phish_detector.llm import LocalTriage, NullTriage, OpenAITriage
from ai_phish_detector.report import build_report, render_json, render_text
from ai_phish_detector.rules import check_text

ROOT = Path(__file__).resolve().parents[1]


def _types(result):
    return {s.signal_type for s in result.signals}


class TestVerdicts(unittest.TestCase):
    def test_verdict_thresholds(self):
        self.assertEqual(verdict_for_score(0), "Safe")
        self.assertEqual(verdict_for_score(19), "Safe")
        self.assertEqual(verdict_for_score(20), "Suspicious")
        self.assertEqual(verdict_for_score(49), "Suspicious")
        self.assertEqual(verdict_for_score(50), "Likely Phishing")
        self.assertEqual(verdict_for_score(100), "Likely Phishing")


class TestRules(unittest.TestCase):
    def test_shortener(self):
        result = check("Check this out: https://bit.ly/3abcXYZ")
        self.assertIn("URL Shortener", _types(result))

    def test_lookalike_digit_substitution(self):
        result = check("Log in here: https://paypa1.com/login")
        self.assertIn("Lookalike Domain", _types(result))
        self.assertEqual(result.verdict, "Suspicious")

    def test_lookalike_punycode(self):
        result = check("See https://xn--pple-43d.com/login for details")
        self.assertIn("Lookalike Domain", _types(result))

    def test_lookalike_hyphenated_brand(self):
        result = check("Update your account at https://apple-support-login.com/verify")
        self.assertIn("Lookalike Domain", _types(result))

    def test_official_domain_is_not_lookalike(self):
        result = check("Visit https://paypal.com for help")
        self.assertNotIn("Lookalike Domain", _types(result))

    def test_deceptive_url_brand_before_at_sign(self):
        # The classic @ trick: paypal.com is only a username, the
        # real host is evil-login.example.net.
        result = check("Log in: https://paypal.com@evil-login.example.net/login")
        self.assertIn("Deceptive URL", _types(result))
        signal = [s for s in result.signals if s.signal_type == "Deceptive URL"][0]
        self.assertEqual(signal.score, 25)
        self.assertEqual(signal.severity, "High")
        self.assertEqual(result.verdict, "Suspicious")

    def test_deceptive_url_percent_encoded_brand(self):
        result = check("See https://paypal%2ecom@evil.example.net/ to continue.")
        self.assertIn("Deceptive URL", _types(result))
        signal = [s for s in result.signals if s.signal_type == "Deceptive URL"][0]
        self.assertEqual(signal.score, 25)

    def test_deceptive_url_embedded_credentials(self):
        result = check("Open https://user:secret@example.net/account now.")
        self.assertIn("Deceptive URL", _types(result))
        signal = [s for s in result.signals if s.signal_type == "Deceptive URL"][0]
        self.assertEqual(signal.score, 15)
        self.assertEqual(signal.severity, "Medium")

    def test_deceptive_url_brand_on_genuine_host_is_not_high(self):
        # Host really is paypal.com, so no borrowed-brand decoy;
        # embedded credentials are still unusual (Medium only).
        result = check("See https://paypal.com@paypal.com/account")
        signal = [s for s in result.signals if s.signal_type == "Deceptive URL"]
        self.assertEqual(len(signal), 1)
        self.assertEqual(signal[0].score, 15)

    def test_plain_official_url_has_no_deceptive_signal(self):
        result = check("Visit https://paypal.com/account for help")
        self.assertNotIn("Deceptive URL", _types(result))

    def test_ip_address_url(self):
        result = check("Open http://192.168.0.10/login to continue")
        self.assertIn("IP Address URL", _types(result))

    def test_http_login_link(self):
        result = check("Log in at http://example-bank.com/login with your password")
        self.assertIn("Insecure HTTP Login Link", _types(result))

    def test_urgency_language(self):
        result = check("Your account will be suspended within 24 hours, act now!")
        self.assertIn("Urgency / Threat Language", _types(result))

    def test_impersonation_needs_an_action(self):
        # A brand name on its own is not impersonation.
        self.assertNotIn("Impersonation", _types(check("I love my bank.")))
        result = check("This is your bank. Click here to verify your account.")
        self.assertIn("Impersonation", _types(result))

    def test_credential_request(self):
        result = check("Please reply with your password and verification code.")
        self.assertIn("Credential / Payment Request", _types(result))

    def test_mismatched_link_text(self):
        result = check("Visit [paypal.com](https://evil-login.example.net/) to continue.")
        self.assertIn("Mismatched Link Text", _types(result))

    def test_attachment_qr_bait(self):
        result = check("Scan the QR code to verify your account.")
        self.assertIn("Suspicious Attachment / QR Bait", _types(result))


class TestExamples(unittest.TestCase):
    def test_phishing_example_is_likely_phishing(self):
        text = (ROOT / "examples" / "phishing_example.txt").read_text(encoding="utf-8")
        result = check(text)
        self.assertEqual(result.verdict, "Likely Phishing")
        self.assertGreaterEqual(result.score, 50)
        for expected in (
            "Lookalike Domain",
            "Urgency / Threat Language",
            "Impersonation",
            "Credential / Payment Request",
        ):
            self.assertIn(expected, _types(result))

    def test_legit_example_is_safe(self):
        text = (ROOT / "examples" / "legit_example.txt").read_text(encoding="utf-8")
        result = check(text)
        self.assertEqual(result.verdict, "Safe")
        self.assertLessEqual(result.score, 19)
        self.assertEqual(result.signals, [])


class TestTriageAndReport(unittest.TestCase):
    def test_local_triage_drops_genuine_brand_impersonation(self):
        # A genuine PayPal message linking to paypal.com is not
        # impersonation; local triage drops that signal.
        text = "PayPal here. Log in at https://paypal.com/signin to review your account."
        raw = check(text, triage=NullTriage())
        self.assertIn("Impersonation", _types(raw))
        local = check(text)
        self.assertNotIn("Impersonation", _types(local))
        self.assertEqual(local.verdict, "Safe")

    def test_no_llm_raw_signals_kept(self):
        text = (ROOT / "examples" / "phishing_example.txt").read_text(encoding="utf-8")
        result = check(text, triage=NullTriage())
        self.assertEqual(result.verdict, "Likely Phishing")

    def test_openai_triage_without_key_falls_back_to_local(self):
        triage = OpenAITriage(api_key="")
        self.assertFalse(triage.api_key)  # empty key counts as no key
        text = (ROOT / "examples" / "phishing_example.txt").read_text(encoding="utf-8")
        result = check(text, triage=triage)
        self.assertEqual(result.verdict, "Likely Phishing")

    def test_report_json_and_text(self):
        result = check("Your account will be suspended within 24 hours, verify immediately at https://bit.ly/abc")
        report = build_report(result, version="0.1.0")
        self.assertEqual(report["tool"], "ai-phish-detector")
        self.assertEqual(report["verdict"], result.verdict)
        self.assertEqual(report["score"], result.score)
        data = json.loads(render_json(report))
        self.assertEqual(data["verdict"], result.verdict)
        text = render_text(report)
        self.assertIn(result.verdict, text)
        self.assertIn("score", text)

    def test_safe_report_says_based_on_these_checks(self):
        text = (ROOT / "examples" / "legit_example.txt").read_text(encoding="utf-8")
        report = build_report(check(text), version="0.1.0")
        self.assertIn("based on these checks", render_text(report))


class TestCLI(unittest.TestCase):
    def _run_cli(self, *argv):
        return subprocess.run(
            [sys.executable, str(ROOT / "detector.py"), *argv],
            capture_output=True, text=True, cwd=ROOT, timeout=30,
        )

    def test_cli_phishing_example_exit_2(self):
        proc = self._run_cli("--file", str(ROOT / "examples" / "phishing_example.txt"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Likely Phishing", proc.stdout)

    def test_cli_legit_example_exit_0(self):
        proc = self._run_cli("--file", str(ROOT / "examples" / "legit_example.txt"))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Safe", proc.stdout)

    def test_cli_url_mode(self):
        proc = self._run_cli("--url", "https://paypa1.com/login", "--json")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "Suspicious")

    def test_cli_stdin(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "detector.py")],
            input="Your bank account will be closed, verify immediately, click here to log in.",
            capture_output=True, text=True, cwd=ROOT, timeout=30,
        )
        self.assertIn("Suspicious", proc.stdout)


if __name__ == "__main__":
    unittest.main()
