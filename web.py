#!/usr/bin/env python3
"""AI Phish Detector — local web UI (stdlib only).

Run:
    python web.py            # http://127.0.0.1:8000
    python web.py --port 9000

Paste a message, email, SMS, or a single URL into the page and get
the same verdict, score, and plain-language reasons as the CLI.
Pasting raw email headers / .eml content also works: the headers
(sender, Reply-To, SPF / DKIM / DMARC results) are analysed too.

Privacy: the server binds to 127.0.0.1 by default, makes no network
calls, loads no external assets, and keeps nothing you paste. The
check runs entirely on your machine, exactly like the CLI. Do not
paste real passwords or verification codes into it — or anywhere.
"""

from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai_phish_detector import __version__  # noqa: E402
from ai_phish_detector.detector import check  # noqa: E402
from ai_phish_detector.report import build_report  # noqa: E402

# Generous enough for a pasted .eml file (headers + HTML body);
# still bounded so a huge paste cannot tie up the local server.
MAX_TEXT_CHARS = 100_000

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Phish Detector — is this message a scam?</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 0; background: #f6f7f9; color: #1a1d21; }
  main { max-width: 720px; margin: 0 auto; padding: 24px 16px 48px; }
  h1 { font-size: 1.6rem; margin-bottom: 4px; }
  .sub { color: #555; margin-top: 0; }
  textarea { width: 100%; min-height: 160px; padding: 12px; font-size: 1rem;
             border: 1px solid #c9ced6; border-radius: 10px; box-sizing: border-box; }
  .row { display: flex; gap: 8px; flex-wrap: wrap; margin: 12px 0; }
  button { padding: 10px 18px; font-size: 1rem; border-radius: 10px; border: 1px solid #c9ced6;
           background: #fff; cursor: pointer; }
  button.primary { background: #1a56db; border-color: #1a56db; color: #fff; font-weight: 600; }
  #result { display: none; background: #fff; border: 1px solid #e2e5ea; border-radius: 12px; padding: 16px 20px; }
  #verdict { font-size: 1.35rem; font-weight: 700; margin: 0 0 4px; }
  .safe { color: #137333; } .suspicious { color: #b06000; } .phishing { color: #b3261e; }
  .signal { border-top: 1px solid #eceef1; padding: 10px 0; }
  .signal b { display: block; }
  .note { color: #555; font-size: 0.9rem; }
</style>
</head>
<body>
<main>
  <h1>AI Phish Detector</h1>
  <p class="sub">Paste a suspicious message, email, SMS, or link — or raw email
  headers / .eml content to check the sender and SPF / DKIM / DMARC results too.
  Get a verdict and the reasons why.</p>
  <textarea id="text" placeholder="Paste the message, link, or raw email (.eml) here…"></textarea>
  <div class="row">
    <button class="primary" id="check">Check</button>
    <button data-example="phishing">Try a phishing example</button>
    <button data-example="legit">Try a normal example</button>
    <button data-example="url">Try a lookalike link</button>
    <button data-example="email">Try a phishing email (.eml)</button>
  </div>
  <section id="result" aria-live="polite">
    <p id="verdict"></p>
    <p id="advice"></p>
    <p id="emailinfo" class="note"></p>
    <div id="signals"></div>
  </section>
  <p class="note">Runs locally on your machine — nothing you paste is uploaded or stored.
  Never paste a real password or verification code. A “Safe” result means these checks
  found nothing suspicious; it cannot prove a message is safe.</p>
</main>
<script>
const EXAMPLES = {
  phishing: "Dear customer,\\n\\nYour Meridian Bank account will be suspended within 24 hours. " +
    "Verify immediately at https://meridian-bank-secure-login.com/verify or your account " +
    "will be closed. This is your final notice.\\n\\nLog in with your password and enter " +
    "the verification code sent to your phone to confirm your account.\\n\\nMeridian Bank Security Team",
  legit: "Hello Alex,\\n\\nThank you for your order #4821 from Northwind Books. Your order " +
    "has shipped and is expected to arrive on Friday.\\n\\nYou can track your order here:\\n" +
    "https://northwindbooks.com/orders/4821\\n\\nThank you for shopping with us.\\n\\n" +
    "Northwind Books customer service",
  url: "https://paypa1.com/login",
  email: "Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=paypa1.com; " +
    "dkim=fail header.d=paypa1.com; dmarc=fail header.from=paypa1.com\\n" +
    "From: \\"PayPal Support\\" <security@paypa1.com>\\n" +
    "Reply-To: <support@paypa1-help.example.net>\\n" +
    "Subject: Urgent: verify immediately or your account will be suspended\\n" +
    "Message-ID: <abc123@paypa1.com>\\n\\n" +
    "Dear customer,\\n\\nYour PayPal account will be suspended within 24 hours. " +
    "Verify immediately at https://paypa1.com/login and log in with your password " +
    "and verification code.\\n\\nPayPal Support Team"
};
const textEl = document.getElementById("text");
document.querySelectorAll("[data-example]").forEach(btn => {
  btn.addEventListener("click", () => { textEl.value = EXAMPLES[btn.dataset.example]; run(); });
});
document.getElementById("check").addEventListener("click", run);

async function run() {
  const box = document.getElementById("result");
  const verdictEl = document.getElementById("verdict");
  const adviceEl = document.getElementById("advice");
  const signalsEl = document.getElementById("signals");
  box.style.display = "block";
  verdictEl.className = ""; verdictEl.textContent = "Checking…";
  adviceEl.textContent = ""; signalsEl.replaceChildren();
  document.getElementById("emailinfo").textContent = "";
  let data;
  try {
    const resp = await fetch("/api/check", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({text: textEl.value})
    });
    data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Something went wrong.");
  } catch (err) {
    verdictEl.textContent = "Could not check that";
    adviceEl.textContent = err.message;
    return;
  }
  verdictEl.textContent = data.verdict + "  (score " + data.score + ")";
  verdictEl.className = data.verdict === "Safe" ? "safe"
    : data.verdict === "Suspicious" ? "suspicious" : "phishing";
  adviceEl.textContent = data.advice;
  const emailEl = document.getElementById("emailinfo");
  if (data.email) {
    const a = data.email.authentication || {};
    const auth = ["spf", "dkim", "dmarc"]
      .map(m => m.toUpperCase() + " " + (a[m] || "no result")).join(", ");
    emailEl.textContent = "Email headers — From: " + (data.email.from || "unknown") +
      (data.email.reply_to ? " · Reply-To: " + data.email.reply_to : "") +
      " · Authentication: " + auth +
      " (as recorded in the pasted headers)";
  } else {
    emailEl.textContent = "";
  }
  if (!data.signals.length) {
    const p = document.createElement("p");
    p.textContent = "No phishing signals found.";
    signalsEl.appendChild(p);
  }
  for (const s of data.signals) {
    const div = document.createElement("div"); div.className = "signal";
    const head = document.createElement("b");
    head.textContent = s.severity + " (+" + s.score + ") — " + s.type + ": " + s.title;
    const why = document.createElement("p"); why.textContent = "Why: " + s.explanation;
    const todo = document.createElement("p"); todo.textContent = "What to do: " + s.advice;
    div.append(head, why, todo);
    if (s.evidence) {
      const ev = document.createElement("p"); ev.className = "note";
      ev.textContent = "Evidence: " + s.evidence; div.appendChild(ev);
    }
    signalsEl.appendChild(div);
  }
}
</script>
</body>
</html>
"""


def check_payload(payload):
    """Validate a decoded JSON payload and return (status, report dict)."""
    if not isinstance(payload, dict) or not isinstance(payload.get("text"), str):
        return 400, {"error": "Send JSON like {\"text\": \"the message to check\"}."}
    text = payload["text"]
    if not text.strip():
        return 400, {"error": "Paste a message or link first."}
    if len(text) > MAX_TEXT_CHARS:
        return 413, {"error": f"That is too long to check (max {MAX_TEXT_CHARS} characters)."}
    return 200, build_report(check(text), version=__version__)


class Handler(BaseHTTPRequestHandler):
    server_version = "ai-phish-detector-web"

    def _send(self, status, body, content_type):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8")
        else:
            self._send(404, json.dumps({"error": "not found"}), "application/json")

    def do_POST(self):
        if self.path != "/api/check":
            self._send(404, json.dumps({"error": "not found"}), "application/json")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_TEXT_CHARS * 4:
            self._send(413, json.dumps({"error": "Request too large."}), "application/json")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send(400, json.dumps({"error": "Body must be JSON."}), "application/json")
            return
        status, report = check_payload(payload)
        self._send(status, json.dumps(report, ensure_ascii=False), "application/json")

    def log_message(self, *args):  # keep pasted content out of logs
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI Phish Detector local web UI")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind address (default 127.0.0.1, this machine only)")
    parser.add_argument("--port", type=int, default=8000, help="Port (default 8000)")
    args = parser.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"warning: binding to {args.host} exposes this page beyond "
              "your machine; anyone who can reach it can use the checker.",
              file=sys.stderr)
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"AI Phish Detector web UI: http://{args.host}:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
