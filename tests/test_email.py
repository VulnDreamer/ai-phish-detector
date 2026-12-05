"""Tests for .eml email header analysis (v0.2.0, stdlib unittest only)."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import web  # noqa: E402
from ai_phish_detector import __version__  # noqa: E402
from ai_phish_detector.detector import check, check_email  # noqa: E402
from ai_phish_detector.email_headers import looks_like_email, parse_email  # noqa: E402
from ai_phish_detector.report import build_report, render_text  # noqa: E402

BENIGN_BODY = "Hello,\n\nHere is the newsletter you asked for.\n\nThanks,\nThe team\n"


def make_eml(headers, body=BENIGN_BODY):
    return "\n".join(headers) + "\n\n" + body


def base_headers(**overrides):
    headers = {
        "From": "News <news@example.com>",
        "To": "alex@example.org",
        "Subject": "Monthly newsletter",
        "Message-ID": "<abc123@example.com>",
        "Return-Path": "<news@example.com>",
    }
    headers.update(overrides)
    return [f"{k}: {v}" for k, v in headers.items() if v is not None]


def types(result):
    return {s.signal_type for s in result.signals}


class TestParseExamples(unittest.TestCase):
    def test_phishing_email_parsed(self):
        raw = (ROOT / "examples" / "phishing_email.eml").read_bytes()
        info = parse_email(raw)
        self.assertEqual(info.from_display, "PayPal Support")
        self.assertEqual(info.from_addr, "security@paypa1.com")
        self.assertEqual(info.from_domain, "paypa1.com")
        self.assertEqual(info.reply_to_domain, "paypa1-help.example.net")
        self.assertEqual(info.return_path_domain, "paypa1.com")
        self.assertEqual(info.message_id_domain, "paypa1.com")
        self.assertEqual(info.auth, {"spf": "fail", "dkim": "fail", "dmarc": "fail"})
        self.assertEqual(info.received_count, 2)
        self.assertIn("mail.paypa1.com", info.received_domains)
        self.assertIn("https://paypa1.com/login", info.links)
        self.assertIn("suspended", info.subject)

    def test_legit_email_parsed(self):
        raw = (ROOT / "examples" / "legit_email.eml").read_bytes()
        info = parse_email(raw)
        self.assertEqual(info.from_addr, "orders@northwindbooks.com")
        self.assertEqual(info.auth, {"spf": "pass", "dkim": "pass", "dmarc": "pass"})
        self.assertEqual(info.received_count, 1)
        self.assertIn("https://northwindbooks.com/orders/4821", info.links)


class TestEmailVerdicts(unittest.TestCase):
    def test_phishing_email_is_likely_phishing(self):
        raw = (ROOT / "examples" / "phishing_email.eml").read_bytes()
        result = check_email(raw)
        self.assertEqual(result.verdict, "Likely Phishing")
        self.assertEqual(result.score, 146)
        for expected in (
            "Sender Impersonation", "Lookalike Sender Domain",
            "Reply-To Mismatch", "SPF Fail", "DKIM Fail", "DMARC Fail",
            "Urgency / Threat Language", "Impersonation",
            "Credential / Payment Request",
        ):
            self.assertIn(expected, types(result))
        # The body link is the same lookalike domain as the sender:
        # counted once (sender), not twice.
        self.assertNotIn("Lookalike Domain", types(result))

    def test_legit_email_is_safe(self):
        raw = (ROOT / "examples" / "legit_email.eml").read_bytes()
        result = check_email(raw)
        self.assertEqual(result.verdict, "Safe")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.signals, [])

    def test_report_includes_email_summary(self):
        raw = (ROOT / "examples" / "phishing_email.eml").read_bytes()
        report = build_report(check_email(raw), version=__version__)
        self.assertEqual(report["version"], "0.3.0")
        self.assertEqual(report["email"]["from"], "security@paypa1.com")
        self.assertEqual(report["email"]["authentication"]["dmarc"], "fail")
        text = render_text(report)
        self.assertIn("Email headers:", text)
        self.assertIn("SPF fail, DKIM fail, DMARC fail", text)

    def test_version_bumped(self):
        self.assertEqual(__version__, "0.3.0")


class TestAuthSignals(unittest.TestCase):
    def test_all_auth_fail_is_suspicious_alone(self):
        raw = make_eml(base_headers(**{
            "Authentication-Results":
                "mx.example.org; spf=fail smtp.mailfrom=example.com; "
                "dkim=fail header.d=example.com; dmarc=fail header.from=example.com",
        }))
        result = check_email(raw)
        self.assertTrue({"SPF Fail", "DKIM Fail", "DMARC Fail"} <= types(result))
        self.assertEqual(result.score, 35)
        self.assertEqual(result.verdict, "Suspicious")

    def test_spf_softfail_and_received_spf_fallback(self):
        raw = make_eml(base_headers(**{
            "Authentication-Results": "mx.example.org; spf=softfail smtp.mailfrom=example.com",
        }))
        result = check_email(raw)
        self.assertIn("SPF Softfail", types(result))
        self.assertEqual(result.score, 5)

        raw = make_eml(base_headers(**{
            "Received-SPF": "fail (sender is not authorised) client-ip=203.0.113.10",
        }))
        self.assertIn("SPF Fail", types(check_email(raw)))

    def test_auth_pass_and_none_score_nothing(self):
        for auth in ("spf=pass; dkim=pass; dmarc=pass",
                     "spf=none; dkim=none; dmarc=none"):
            raw = make_eml(base_headers(**{
                "Authentication-Results": f"mx.example.org; {auth}",
            }))
            result = check_email(raw)
            self.assertEqual(result.score, 0, auth)
            self.assertEqual(result.verdict, "Safe")


class TestMismatchSignals(unittest.TestCase):
    def test_reply_to_mismatch(self):
        raw = make_eml(base_headers(**{"Reply-To": "<help@other.example.net>"}))
        result = check_email(raw)
        self.assertIn("Reply-To Mismatch", types(result))
        self.assertEqual(result.score, 15)

    def test_reply_to_subdomain_is_not_a_mismatch(self):
        raw = make_eml(base_headers(**{
            "From": "News <news@mail.example.com>",
            "Reply-To": "<help@example.com>",
            "Return-Path": "<bounces@mail.example.com>",
        }))
        self.assertNotIn("Reply-To Mismatch", types(check_email(raw)))

    def test_return_path_and_message_id_mismatch(self):
        raw = make_eml(base_headers(**{
            "Return-Path": "<bounce@sender.example.net>",
            "Message-ID": "<abc123@sender.example.net>",
        }))
        result = check_email(raw)
        self.assertIn("Return-Path Mismatch", types(result))
        self.assertIn("Message-ID Mismatch", types(result))
        self.assertEqual(result.score, 20)

    def test_display_name_brand_impersonation(self):
        raw = make_eml(base_headers(**{"From": '"PayPal Support" <help@random.example.net>'}))
        result = check_email(raw)
        self.assertIn("Sender Impersonation", types(result))

    def test_genuine_brand_sender_is_not_impersonation(self):
        raw = make_eml(base_headers(**{
            "From": '"PayPal" <service@paypal.com>',
            "Return-Path": "<service@paypal.com>",
            "Message-ID": "<abc123@paypal.com>",
        }))
        result = check_email(raw)
        self.assertNotIn("Sender Impersonation", types(result))
        self.assertNotIn("Lookalike Sender Domain", types(result))

    def test_lookalike_sender_domain(self):
        raw = make_eml(base_headers(**{
            "From": "Security <security@paypa1.com>",
            "Return-Path": "<security@paypa1.com>",
            "Message-ID": "<abc123@paypa1.com>",
        }))
        result = check_email(raw)
        self.assertIn("Lookalike Sender Domain", types(result))
        self.assertEqual(result.verdict, "Suspicious")


class TestBodyAndAttachments(unittest.TestCase):
    def test_html_body_links_and_mismatched_text(self):
        raw = make_eml(
            base_headers(**{"Content-Type": 'text/html; charset="utf-8"'}),
            body=('<html><body><p>Verify your account at '
                  '<a href="https://paypa1.com/login">paypal.com</a></p>'
                  "</body></html>"),
        )
        info = parse_email(raw)
        self.assertIn("https://paypa1.com/login", info.links)
        self.assertIn("paypal.com", info.html_text)
        result = check_email(raw)
        self.assertIn("Mismatched Link Text", types(result))
        self.assertIn("Lookalike Domain", types(result))

    def test_executable_attachment(self):
        raw = (
            "From: Billing <billing@example.com>\n"
            "To: alex@example.org\n"
            "Subject: Your invoice\n"
            "Message-ID: <inv1@example.com>\n"
            "MIME-Version: 1.0\n"
            'Content-Type: multipart/mixed; boundary="BOUND"\n'
            "\n"
            "--BOUND\n"
            'Content-Type: text/plain; charset="utf-8"\n'
            "\n"
            "Your invoice is attached.\n"
            "--BOUND\n"
            'Content-Type: application/octet-stream; name="invoice.exe"\n'
            'Content-Disposition: attachment; filename="invoice.exe"\n'
            "Content-Transfer-Encoding: base64\n"
            "\n"
            "TVqQAAMAAAAEAAAA\n"
            "--BOUND--\n"
        )
        info = parse_email(raw)
        self.assertEqual(info.attachments, ["invoice.exe"])
        self.assertIn("Executable Attachment", types(check_email(raw)))


class TestMalformedAndDetection(unittest.TestCase):
    def test_malformed_eml_does_not_crash(self):
        for raw in ("", "!!! not an email at all !!!",
                    "From: [broken\nSubject: hi\n\nbody",
                    b"\xff\xfe\x00binary garbage",
                    "From: a@example.com\nContent-Type: multipart/mixed; "
                    'boundary="X"\n\n--X\nContent-Transfer-Encoding: '
                    "base64\n\n@@@not-base64@@@\n--X--\n"):
            result = check_email(raw)
            self.assertIn(result.verdict, ("Safe", "Suspicious", "Likely Phishing"))

    def test_missing_from_is_a_signal(self):
        raw = make_eml(base_headers(From=None))
        self.assertIn("Missing Sender", types(check_email(raw)))

    def test_looks_like_email(self):
        phishing = (ROOT / "examples" / "phishing_email.eml").read_text(encoding="utf-8")
        self.assertTrue(looks_like_email(phishing))
        for name in ("phishing_example.txt", "legit_example.txt"):
            text = (ROOT / "examples" / name).read_text(encoding="utf-8")
            self.assertFalse(looks_like_email(text), name)
        self.assertFalse(looks_like_email("From: your bank, click here"))
        self.assertFalse(looks_like_email("https://paypa1.com/login"))

    def test_check_autodetects_pasted_headers(self):
        raw = (ROOT / "examples" / "phishing_email.eml").read_text(encoding="utf-8")
        result = check(raw)
        self.assertEqual(result.verdict, "Likely Phishing")
        self.assertEqual(result.score, 146)
        self.assertIsNotNone(result.email)

    def test_web_payload_autodetects_eml(self):
        for name, verdict, score in (
            ("phishing_email.eml", "Likely Phishing", 146),
            ("legit_email.eml", "Safe", 0),
        ):
            text = (ROOT / "examples" / name).read_text(encoding="utf-8")
            status, report = web.check_payload({"text": text})
            self.assertEqual(status, 200, name)
            self.assertEqual(report["verdict"], verdict, name)
            self.assertEqual(report["score"], score, name)
            self.assertIn("email", report, name)


class TestEmailCLI(unittest.TestCase):
    def _run_cli(self, *argv):
        return subprocess.run(
            [sys.executable, str(ROOT / "detector.py"), *argv],
            capture_output=True, text=True, cwd=ROOT, timeout=30,
        )

    def test_cli_eml_phishing_exit_2_json(self):
        proc = self._run_cli("--eml", str(ROOT / "examples" / "phishing_email.eml"), "--json")
        self.assertEqual(proc.returncode, 2)
        data = json.loads(proc.stdout)
        self.assertEqual(data["verdict"], "Likely Phishing")
        self.assertEqual(data["score"], 146)
        self.assertEqual(data["version"], "0.3.0")
        self.assertEqual(data["email"]["authentication"]["spf"], "fail")

    def test_cli_eml_legit_exit_0(self):
        proc = self._run_cli("--eml", str(ROOT / "examples" / "legit_email.eml"))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Safe", proc.stdout)
        self.assertIn("SPF pass, DKIM pass, DMARC pass", proc.stdout)

    def test_cli_file_autodetects_eml_extension(self):
        proc = self._run_cli("--file", str(ROOT / "examples" / "phishing_email.eml"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Likely Phishing", proc.stdout)

    def test_cli_eml_missing_file(self):
        proc = self._run_cli("--eml", str(ROOT / "examples" / "nope.eml"))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no such file", proc.stderr)


if __name__ == "__main__":
    unittest.main()
