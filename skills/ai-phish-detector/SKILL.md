---
name: ai-phish-detector
description: Check whether a pasted message, email, SMS, single URL, or .eml email file (including headers — sender spoofing, Reply-To mismatch, SPF/DKIM/DMARC results) is likely phishing, with a score and plain-language reasons. Use when the user asks "is this a scam / phishing / legit?", pastes a suspicious bank, delivery, or support message or raw email headers, shares a suspicious link or .eml file, or wants a second opinion before clicking, logging in, or paying. Runs locally, no API key, nothing uploaded.
---

# AI Phish Detector

Score-based phishing detection for pasted messages, single URLs,
and `.eml` email files (header analysis included).
Repository: https://github.com/VulnDreamer/ai-phish-detector

The detector is rule-based and explainable: every signal comes with a
reason and what to do next, so report the reasons, not just the score.

## When to use

- The user pastes a message, email, or SMS and asks whether it is a
  scam, phishing, or legit.
- The user shares a suspicious link (lookalike domain, shortener,
  IP-address URL, login page over plain HTTP).
- The user has an `.eml` file or raw email headers and wants the
  sender checked (display-name impersonation, Reply-To mismatch,
  SPF / DKIM / DMARC failures).
- The user is about to click, log in, pay, or send a code and wants a
  second opinion first.

Do not use it to declare a message definitely safe, and never ask the
user for a password, verification code, or card details to "check".

## How to run

Python 3.10+, standard library only, no API key, no network by default.

```bash
git clone https://github.com/VulnDreamer/ai-phish-detector.git
cd ai-phish-detector

# Check a pasted message
python detector.py "Your account will be closed, verify immediately at https://..."

# Check a message from a file
python detector.py --file examples/phishing_example.txt

# Check a single URL
python detector.py --url https://paypa1.com/login

# Check an email file, including headers
python detector.py --eml message.eml
python detector.py --file message.eml   # .eml extension auto-detected
# Pasted raw headers / .eml content are also auto-detected as CLI
# text, on stdin, and in the web UI paste box.

# JSON output (best for agents parsing the result)
python detector.py --file suspicious.txt --json

# Local web UI for humans who prefer a paste box over a terminal
python web.py            # then open http://127.0.0.1:8000
```

For humans browsing the web, there is also a Chrome/Edge
(Manifest V3) browser extension in `browser-extension/`:
right-click a link to check it in-page, toolbar popup to paste a
link/message, optional hover warning for Suspicious+ links (off
by default; all-sites access is an optional permission requested
only when the user enables it). Same
rules and scores as the CLI, fully local (no network, no data
collection, links never fetched). Install via Developer mode →
Load unpacked → select `browser-extension/`; see
`browser-extension/README.md`. Suggest it when the user keeps
asking about links they meet while browsing.

Exit codes: `0` Safe, `1` Suspicious, `2` Likely Phishing.
JSON fields: `verdict`, `score`, `advice`, and `signals[]` with
`type`, `severity`, `score`, `title`, `explanation`, `advice`, and
`evidence` when a link is involved. Email checks add an `email`
object (`from`, `reply_to`, `authentication` with `spf` / `dkim` /
`dmarc`, `received_hops`, `links`, `attachments`, ...).

Optional LLM explanation: pass `--llm` with
`AI_PHISH_DETECTOR_LLM_API_KEY` (or `OPENAI_API_KEY`) set in the
environment. Without a key it falls back silently to local triage.
`--no-llm` shows raw rule signals. Never put a key in a command,
file, or report — environment variables only.

## Use as an MCP server (preferred when available)

If your client supports MCP, prefer the tools over shelling out to
the CLI — same detector, same verdicts and scores, structured
output. `mcp_server.py` in the repo root is a stdio JSON-RPC MCP
server (Python standard library only, no SDK, no network, nothing
stored). Client config:

```json
{
  "mcpServers": {
    "ai-phish-detector": {
      "command": "python",
      "args": ["/path/to/ai-phish-detector/mcp_server.py"]
    }
  }
}
```

Tools: `check_message` (`text` — pasted message/email/SMS, raw
headers auto-detected), `check_url` (`url` — analysed as text,
never fetched), and `check_email` (`raw` — raw `.eml` content
with header analysis: sender impersonation, Reply-To mismatch,
SPF/DKIM/DMARC). Each returns the CLI `--json` report (`verdict`,
`score`, `advice`, `signals[]`, plus `email` for `check_email`)
as text content and `structuredContent`. The safety boundaries
below apply exactly as with the CLI — Safe is not a guarantee,
never ask for passwords or codes, do not click links.

## Interpreting the verdict

| Verdict | Score | Meaning |
| --- | --- | --- |
| Safe | 0–19 | Nothing suspicious found by these checks |
| Suspicious | 20–49 | Some phishing signals; check before acting |
| Likely Phishing | 50+ | Several strong signals together |

Signals include lookalike / typosquat domains, deceptive URLs
(the `@` trick: `https://paypal.com@evil.example/` — the brand
before the `@` is just a username, the real host follows it),
URL shorteners,
IP-address URLs, insecure HTTP login links, urgency / threat
language, impersonation of a bank / delivery company / support team,
credential or payment requests, mismatched link text, and suspicious
attachment / QR bait. Email checks add sender display-name
impersonation (name claims a brand the address is not from),
lookalike sender domains, Reply-To / Return-Path / Message-ID
domain mismatches, SPF / DKIM / DMARC failures from
`Authentication-Results`, missing sender, and executable
attachments.

Authentication caveat to pass on: results are read from the file's
`Authentication-Results` header, not looked up live. They are real
evidence only if the user's own mail provider added that header
when the mail arrived; a header in a file someone handed them
could be forged. `pass` / `none` score nothing, and forwarding
can break SPF/DKIM on genuine mail, so auth failures alone are
Suspicious at most — they need corroborating signals.

When reporting back, give: the verdict and score, each signal in
plain language, and the concrete next step (do not click / do not log
in / contact the organisation through its official app or site).

## Safety boundaries

- **Safe is not a guarantee.** A Safe result only means the message
  looks safe based on these checks. A clever phishing message can
  pass. If the user was not expecting the message, advise verifying
  through the organisation's official site or app anyway.
- Never ask the user to paste a real password, verification code, or
  card number into the detector, the web UI, or the chat.
- Default mode makes no network calls and uploads nothing; the
  message never leaves the machine. The web UI binds to `127.0.0.1`
  only and stores nothing that is pasted.
- Do not click suspicious links yourself, log in on the user's
  behalf, or contact the sender. The detector analyses text only.
- A full `.eml` file can contain personal details (addresses,
  order numbers). Check the file the user points you at; do not
  ask them to forward their whole mailbox, and do not quote
  unrelated personal details from the headers back unnecessarily.
- These are heuristic checks: a clumsy genuine message can trip a
  signal. Present the verdict as a second opinion, not a decision.

## Examples (verified)

```bash
python detector.py --file examples/phishing_example.txt
# Likely Phishing, score 66, exit 2
# Lookalike Domain 15, Urgency 16, Impersonation 15,
# Credential Request 20

python detector.py --file examples/legit_example.txt
# Safe, score 0, no signals, exit 0

python detector.py --url https://paypa1.com/login
# Suspicious, score 25 (Lookalike Domain: paypa1 vs paypal), exit 1

python detector.py --eml examples/phishing_email.eml
# Likely Phishing, score 146, exit 2
# Headers: Sender Impersonation 20, Lookalike Sender Domain 25,
# Reply-To Mismatch 15, SPF Fail 10, DKIM Fail 10, DMARC Fail 15
# Body: Urgency 16, Impersonation 15, Credential Request 20

python detector.py --eml examples/legit_email.eml
# Safe, score 0, no signals, exit 0 (SPF/DKIM/DMARC pass)
```

## Tests

```bash
python -m unittest discover -s tests -v   # 81 tests
node --test browser-extension/tests/detector.test.js   # 13 JS parity tests
```
