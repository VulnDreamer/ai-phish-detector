# AI Phish Detector

[![CI](https://github.com/VulnDreamer/ai-phish-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/VulnDreamer/ai-phish-detector/actions/workflows/ci.yml)

## Try it in 10 seconds

```bash
git clone https://github.com/VulnDreamer/ai-phish-detector.git
cd ai-phish-detector
python detector.py --file examples/phishing_example.txt   # Likely Phishing, score 66
python detector.py --file examples/legit_example.txt      # Safe, score 0
python detector.py --url https://paypa1.com/login         # Suspicious, score 25
python web.py                                              # web UI: http://127.0.0.1:8000
```

Paste a message, email, or SMS — or a single URL — and find out
whether it is likely phishing. You get a verdict, a score, and a
plain-language reason for every signal, so you can see *why* it
looks suspicious instead of just trusting a number.

v1 is rule-based: fast, explainable, and it needs **no API key**
by default. A local, no-network triage step cuts false positives,
and an optional OpenAI-compatible LLM explanation can be enabled
(see "LLM explanation" below). Nothing is uploaded in default
mode — the check runs entirely on your machine.

## Verdicts

| Verdict | Score | Meaning |
| --- | --- | --- |
| Safe | 0–19 | Nothing suspicious found by these checks |
| Suspicious | 20–49 | Some phishing signals; check before acting |
| Likely Phishing | 50+ | Several strong signals together |

A verdict is always what *these checks* found, never a
guarantee. A Safe result says the message "looks safe based on
these checks" — it cannot prove a message is safe. If you were
not expecting the message, verify through the organisation's
official site or app, even when the verdict is Safe.

## What v1 detects

| Signal | Severity | Score | Example |
| --- | --- | --- | --- |
| URL Shortener | Medium | 15 | `bit.ly`, `t.co`, `tinyurl.com` hiding the real destination |
| Lookalike Domain | High/Medium | 15–25 | `paypa1.com`, `apple-support-login.com`, punycode `xn--` domains, a brand name in a subdomain of an unrelated site |
| IP Address URL | High | 20 | `http://192.168.0.10/login` instead of a domain name |
| Insecure HTTP Login Link | Medium | 15 | a login / payment link over plain `http` |
| Urgency / Threat Language | Medium | up to 16 | "account will be suspended", "within 24 hours", "final notice" |
| Impersonation | Medium | 15 | claims to be a bank, delivery company, or support team *and* asks you to click / log in / pay |
| Credential / Payment Request | High/Medium | up to 20 | asks for a password, verification code, card number, or payment |
| Mismatched Link Text | High | 25 | link text shows `paypal.com` but goes to another domain |
| Suspicious Attachment / QR Bait | Medium | 10 | "download the attachment", "scan the QR code to verify" |

Notes:

- One bad link cannot inflate the score on its own: the
  lookalike rule emits at most one signal per URL (the strongest
  match), and urgency is capped at 16 so urgency alone can never
  reach "Likely Phishing".
- Ordinary messages score nothing: a plain order confirmation,
  a tracking link to the shop's own domain, or the words
  "customer service" on their own are not signals. A signal
  needs a suspicious combination — e.g. a brand name *plus* a
  request to log in.
- The lookalike rule knows about 20 well-known brands
  (PayPal, Google, Apple, Amazon, Microsoft, Netflix, banks,
  delivery companies, and others) and their exact official
  domains. A link to the exact official domain is never flagged.

## LLM explanation

Default (no flag, no key needed): **local triage**. It drops a
signal only when the message itself proves it wrong — e.g. an
Impersonation signal is dropped when the message names a brand
and links to that brand's *exact* official domain (a genuine
PayPal message linking to `paypal.com` is not impersonation),
and an Urgency signal is dropped when the message explicitly
says no action is needed. Anything it cannot prove safe is kept.

Optional LLM explanation, stdlib only, no new dependencies:

```bash
export AI_PHISH_DETECTOR_LLM_API_KEY="..."   # or OPENAI_API_KEY
export AI_PHISH_DETECTOR_LLM_MODEL="gpt-4o-mini"          # optional
export AI_PHISH_DETECTOR_LLM_BASE_URL="https://api.openai.com/v1"  # optional
python detector.py --file suspicious.txt --llm
# or: AI_PHISH_DETECTOR_LLM=1 python detector.py --file suspicious.txt
```

With `--llm` and no key set, the detector falls back silently to
local triage and never fails the check. `--no-llm` disables all
triage and shows raw rule signals.

Keys are read only from environment variables. Never commit a key;
there is no `.env` support and no key is written to any report.

## Install

Python 3.10+ only, no third-party dependencies.

```bash
git clone https://github.com/VulnDreamer/ai-phish-detector.git
cd ai-phish-detector
# no pip install needed
```

## Run

```bash
# Check a pasted message (text report)
python detector.py "Your account will be closed, verify immediately at https://..."

# Check a message from a file
python detector.py --file examples/phishing_example.txt

# Check a single URL
python detector.py --url https://paypa1.com/login

# Pipe a message on stdin
echo "Your account will be suspended..." | python detector.py

# JSON output, or write the report to a file
python detector.py --file suspicious.txt --json
python detector.py --file suspicious.txt --json --output report.json

# Enable LLM explanation (optional, needs an API key in env)
python detector.py --file suspicious.txt --llm
```

Exit code is `0` for Safe, `1` for Suspicious, `2` for Likely
Phishing — so scripts can branch on the verdict.

## Web UI

No terminal needed: start the local web UI and paste a message,
email, SMS, or single URL into the page.

```bash
python web.py            # then open http://127.0.0.1:8000
python web.py --port 9000
```

You get the same verdict, score, and plain-language reasons as the
CLI, with one-click examples (phishing / legit / lookalike link) to
try first.

Privacy is the same as the CLI: the server binds to `127.0.0.1`
(this machine only), makes no network calls, loads no external
assets, and stores nothing you paste. Do not paste real passwords
or verification codes into it — or anywhere. And a Safe verdict is
not a guarantee: it only means the message looks safe based on
these checks.

## Use as an AI skill

AI assistants (Muse, Codex, and other Agent Skills–compatible
tools) can use this detector directly via
[`skills/ai-phish-detector/SKILL.md`](skills/ai-phish-detector/SKILL.md).
Copy or symlink that folder into your agent's skills directory, or
point the agent at this repository. The skill covers when to run
the check, the exact commands and exit codes, how to explain the
verdict, and the safety boundaries (never ask for passwords or
codes; Safe is not a guarantee).

## Example output

```
AI Phish Detector — Likely Phishing  (score 66/100+)

Several phishing signals are present together. Do not click any
link, do not log in, and do not send a password, code, or payment
details. ...

[1] Medium (+15) — Lookalike Domain
    Link points to a lookalike / typosquat domain
    Why: The domain meridian-bank-secure-login.com is a hyphenated
    combination of bank / payment words and login / security words.
    What to do: Do not log in on that page. ...

[2] Medium (+16) — Urgency / Threat Language
    ...

[3] Medium (+15) — Impersonation
    ...

[4] High (+20) — Credential / Payment Request
    ...
```

JSON output has the same fields: `verdict`, `score`, `advice`,
and `signals[]` with `type`, `severity`, `score`, `title`,
`explanation`, `advice`, and `evidence` when a link is involved.

## Privacy

- Default mode makes **no network calls** and uploads nothing.
  The message you check never leaves your machine.
- The optional LLM explanation is the only network call in the
  project, and only when you pass `--llm` with a key set.
- Do not paste real passwords or verification codes into the
  detector — or anywhere else — in the first place.

## Limitations

- These are heuristic checks, not a guarantee. A clever phishing
  message can pass them, and a clumsy genuine message can trip
  one. Treat the verdict as a second opinion, not a decision.
- v1 cannot tell whether a domain was registered recently, or
  whether it is on a blocklist — both need network lookups, and
  v1 deliberately makes none by default. That is the most useful
  future improvement (domain-age / reputation check, opt-in).
- The lookalike check uses the last two domain labels as the
  registrable domain (a rough approximation; it does not fetch
  the public suffix list).

## Tests

```bash
python -m unittest discover -s tests -v
```

30 tests, all passing. They cover every rule, both examples,
local triage (a genuine brand message linking to its official
domain is not impersonation), the no-key LLM fallback, JSON /
text reports, the CLI (text, file, URL, stdin, exit codes), and
the web UI payload handling.

Verified results:

- `examples/phishing_example.txt` — **Likely Phishing, score 66**
  (Lookalike Domain 15, Urgency 16, Impersonation 15,
  Credential Request 20), exit code 2.
- `examples/legit_example.txt` — **Safe, score 0**, no signals,
  exit code 0.
- `https://paypa1.com/login` — **Suspicious, score 25**
  (Lookalike Domain), exit code 1.

## Project layout

```
detector.py                   # CLI entry point
web.py                        # local web UI (127.0.0.1 only, stdlib only)
skills/ai-phish-detector/
  SKILL.md                    # Agent Skill for AI assistants
src/ai_phish_detector/
  detector.py                 # orchestration: score signals, decide verdict
  rules.py                    # v1 detectors (8 signal types)
  report.py                   # text + JSON report rendering
  llm.py                      # LocalTriage (default), NullTriage, OpenAITriage
examples/
  phishing_example.txt        # fictional fake bank message, Likely Phishing (66)
  legit_example.txt           # ordinary order confirmation, Safe (0)
tests/
  test_detector.py            # unittest, stdlib only
  test_web.py                 # web UI payload tests
```

## Version

- **v1 (0.1.0)** — Score-based phishing detection for pasted
  messages and single URLs: 8 signal types, Safe / Suspicious /
  Likely Phishing verdicts, local triage by default, optional
  OpenAI-compatible LLM explanation, text + JSON output, a local
  web UI (`python web.py`), and an Agent Skill
  (`skills/ai-phish-detector/SKILL.md`).

## Roadmap

- Email header analysis for `.eml` files (sender spoofing,
  Reply-To mismatch, SPF / DKIM / DMARC results)
- Opt-in domain-age / reputation check (needs network; off by default)
- More brands and more impersonation patterns

## Contributors

- KeyStone / Kidani (VulnDreamer) — project owner, direction and security review
- Muse — built v1 detector, rules, reports, tests, web UI and skill
