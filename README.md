# AI Phish Detector

![Muse](assets/muse-cover.jpg)

[English](README.en.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/VulnDreamer/ai-phish-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/VulnDreamer/ai-phish-detector/actions/workflows/ci.yml)

## Try it in 10 seconds

```bash
git clone https://github.com/VulnDreamer/ai-phish-detector.git
cd ai-phish-detector
python detector.py --file examples/phishing_example.txt   # Likely Phishing, score 66
python detector.py --file examples/legit_example.txt      # Safe, score 0
python detector.py --url https://paypa1.com/login         # Suspicious, score 25
python detector.py --eml examples/phishing_email.eml       # Likely Phishing, score 146
python detector.py --eml examples/legit_email.eml          # Safe, score 0
python web.py                                              # web UI: http://127.0.0.1:8000
```

Paste a message, email, or SMS — or a single URL, or a whole
`.eml` email file — and find out whether it is likely phishing. You get a verdict, a score, and a
plain-language reason for every signal, so you can see *why* it
looks suspicious instead of just trusting a number.

It is rule-based: fast, explainable, and it needs **no API key**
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

## What it detects

| Signal | Severity | Score | Example |
| --- | --- | --- | --- |
| URL Shortener | Medium | 15 | `bit.ly`, `t.co`, `tinyurl.com` hiding the real destination |
| Lookalike Domain | High/Medium | 15–25 | `paypa1.com`, `apple-support-login.com`, punycode `xn--` domains, a brand name in a subdomain of an unrelated site |
| Deceptive URL | High/Medium | 25 / 15 | `https://paypal.com@evil.example/login` — everything before the `@` is just a username; the real site is after it |
| IP Address URL | High | 20 | `http://192.168.0.10/login` instead of a domain name |
| Insecure HTTP Login Link | Medium | 15 | a login / payment link over plain `http` |
| Urgency / Threat Language | Medium | up to 16 | "account will be suspended", "within 24 hours", "final notice" |
| Impersonation | Medium | 15 | claims to be a bank, delivery company, or support team *and* asks you to click / log in / pay |
| Credential / Payment Request | High/Medium | up to 20 | asks for a password, verification code, card number, or payment |
| Mismatched Link Text | High | 25 | link text shows `paypal.com` but goes to another domain |
| Suspicious Attachment / QR Bait | Medium | 10 | "download the attachment", "scan the QR code to verify" |
| Sender Impersonation | High | 20 | display name says "PayPal Support" but the address is not `@paypal.com` |
| Lookalike Sender Domain | High/Medium | 15–25 | mail from `security@paypa1.com` |
| Reply-To Mismatch | Medium | 15 | replies would go to a different domain than the sender |
| Return-Path / Message-ID Mismatch | Medium | 10 each | bounce address or Message-ID minted under another domain |
| SPF Fail / Softfail | Medium/Low | 10 / 5 | `Authentication-Results: spf=fail` |
| DKIM Fail | Medium | 10 | `dkim=fail` — signature does not verify |
| DMARC Fail | Medium | 15 | `dmarc=fail` — fails the From domain's own anti-spoofing policy |
| Missing Sender | Medium | 10 | no usable `From` address in the headers |
| Executable Attachment | High | 20 | an `.exe` / `.scr` / `.ps1` attachment |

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

## Checking an email file (.eml)

Most mail apps can save a message as an `.eml` file (in Gmail:
open the message → ⋮ → "Download message"; in Outlook: drag the
message to a folder, or "Save As"). Then:

```bash
python detector.py --eml message.eml
python detector.py --file message.eml   # .eml extension auto-detected
python detector.py --eml message.eml --json
```

Header analysis runs on top of the usual subject/body checks. It
extracts the From display name and address, Reply-To,
Return-Path, Message-ID domain, the SPF / DKIM / DMARC results
recorded in `Authentication-Results`, the Received chain (hop
count and domains), body links, and attachment filenames — then
scores sender impersonation, lookalike sender domains, domain
mismatches, authentication failures, and executable attachments
(see the signal table above). The report shows a short header
summary; JSON output adds an `email` object with the parsed
fields.

Pasting raw headers / `.eml` content also works everywhere plain
text does: as a CLI argument, on stdin, and in the web UI paste
box. Input that starts with a block of email headers is detected
automatically; ordinary pasted messages are still checked as
plain text.

Two things to know:

- `pass` and `none` authentication results score nothing. Plenty
  of genuine mail has no DKIM/DMARC result, and a pass is the
  absence of a problem, not proof of safety.
- Domain comparisons use the registrable domain, so
  `noreply@mail.paypal.com` and `support@paypal.com` count as the
  same sender, while `support@paypa1.com` does not. Reply-To /
  Return-Path mismatches are Medium, not High: mailing lists,
  helpdesks, and email service providers legitimately send with
  differing domains. They matter when they stack with auth
  failures and a credential request.

Verified examples (both fictional):

- `examples/phishing_email.eml` — **Likely Phishing, score 146**,
  exit code 2. Headers: Sender Impersonation 20, Lookalike Sender
  Domain 25, Reply-To Mismatch 15, SPF Fail 10, DKIM Fail 10,
  DMARC Fail 15. Body: Urgency 16, Impersonation 15, Credential
  Request 20. (The body link points to the same lookalike domain
  as the sender, so it is counted once, not twice.)
- `examples/legit_email.eml` — **Safe, score 0**, no signals,
  exit code 0. SPF/DKIM/DMARC all pass and every domain matches.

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

# Check an email file, including headers (SPF/DKIM/DMARC, Reply-To, ...)
python detector.py --eml message.eml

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
email, SMS, single URL, or raw email headers / `.eml` content
into the page. Pasted headers are detected automatically and get
the same header analysis as `--eml`.

```bash
python web.py            # then open http://127.0.0.1:8000
python web.py --port 9000
```

You get the same verdict, score, and plain-language reasons as the
CLI, with one-click examples (phishing / legit / lookalike link /
phishing email) to try first.

Privacy is the same as the CLI: the server binds to `127.0.0.1`
(this machine only), makes no network calls, loads no external
assets, and stores nothing you paste. Do not paste real passwords
or verification codes into it — or anywhere. And a Safe verdict is
not a guarantee: it only means the message looks safe based on
these checks.

## Browser extension (Chrome / Edge)

Check a link without leaving the page: right-click any link →
**“用 ai-phish-detector 检查此链接”** and get the score, verdict,
and a reason for every signal in a card on the page. The toolbar
popup checks pasted links/messages or the current tab, and an
optional hover warning (**off by default**; enabling it in the
popup asks for all-sites access, and only then flags links
scoring Suspicious or worse when your mouse rests on them —
ordinary links stay quiet, and with it off nothing is injected
into pages).

The extension (`browser-extension/`, Manifest V3) runs the same
rules and scoring as the CLI — a JavaScript port of `rules.py`
plus local triage, parity-tested against the Python examples
(`paypal.com@evil.com/login` → Suspicious 40, `paypa1.com` →
Suspicious 25, `www.paypal.com` → Safe 0). It is fully local:
no network calls, no data collection, nothing you check is
stored, and links are analysed as text, never fetched.

Install (not on the Chrome Web Store yet — load unpacked):

1. Clone this repo and generate the icon PNGs (the repo stores
   text sources only; a stdlib script draws them):
   `python browser-extension/make_icons.py`
   (The zip on GitHub Releases already includes generated icons;
   unzip it and skip this step.)
2. Open `chrome://extensions` (Edge: `edge://extensions`) and
   enable **Developer mode**.
3. **Load unpacked** → select the `browser-extension/` folder.

See [`browser-extension/README.md`](browser-extension/README.md)
for details and the permission-by-permission privacy notes.
The low band is worded “no known risk signals found”, not a
safety endorsement.

## Use as an AI skill

AI assistants (Muse, Codex, and other Agent Skills–compatible
tools) can use this detector directly via
[`skills/ai-phish-detector/SKILL.md`](skills/ai-phish-detector/SKILL.md).
Copy or symlink that folder into your agent's skills directory, or
point the agent at this repository. The skill covers when to run
the check, the exact commands and exit codes, how to explain the
verdict, and the safety boundaries (never ask for passwords or
codes; Safe is not a guarantee).

## Use as an MCP server

AI assistants that speak the
[Model Context Protocol](https://modelcontextprotocol.io) (Claude
Desktop, Claude Code, Cursor, and other MCP clients) can call the
detector as tools. `mcp_server.py` is a stdio JSON-RPC 2.0 MCP
server written with the Python standard library only — no `mcp`
SDK, no third-party dependencies, no network, and nothing pasted
is stored or logged.

Add it to your MCP client's config (adjust the path to where you
cloned this repo):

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

(Use `python3` instead of `python` if that is what your system
calls it.) The client launches the server and talks to it over
stdin/stdout; there is nothing to run by hand.

Tools:

| Tool | Argument | What it does |
| --- | --- | --- |
| `check_message` | `text` | Check a pasted message / email / SMS (raw headers auto-detected) |
| `check_url` | `url` | Check a single URL — analysed as text, never fetched |
| `check_email` | `raw` | Check raw `.eml` content, headers included (SPF/DKIM/DMARC, Reply-To, ...) |

Each tool returns the same report as the CLI `--json` output
(`verdict`, `score`, `advice`, `signals[]`, plus `email` for
`check_email`) as both text content and `structuredContent`.

Safety notes (also in every tool description, so the assistant
sees them): a **Safe verdict is not a guarantee** — it only means
these checks found nothing suspicious, so verify unexpected
messages through the organisation's official site or app. Do not
click links in a suspicious message, and never ask the user for a
password, verification code, or card details. For `check_email`,
SPF/DKIM/DMARC results come from the `Authentication-Results`
header in the pasted content, not a live lookup — trustworthy
only if the user's own mail provider added that header.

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
Email checks add an `email` object: `from`, `from_display`,
`reply_to`, `return_path`, `message_id_domain`, `subject`,
`authentication` (`spf` / `dkim` / `dmarc`), `received_hops`,
`received_domains`, `links`, and `attachments`.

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
- It cannot tell whether a domain was registered recently, or
  whether it is on a blocklist — both need network lookups, and
  it deliberately makes none by default. That is the most useful
  future improvement (domain-age / reputation check, opt-in).
- The lookalike check uses the last two domain labels as the
  registrable domain (a rough approximation; it does not fetch
  the public suffix list).
- Email authentication results are read from the file's
  `Authentication-Results` header — nothing is looked up live.
  They are only as trustworthy as that header: one your own mail
  provider added when the mail arrived is real evidence; one in
  a file someone handed you could be forged. Forwarding can also
  break SPF/DKIM on genuine mail, which is why auth failures are
  Medium and need corroborating signals to reach Likely Phishing.

## Tests

```bash
python -m unittest discover -s tests -v
```

81 tests, all passing. They cover every rule, the text and
`.eml` examples, email header parsing (auth results, mismatches,
display-name impersonation, HTML bodies, executable attachments,
malformed mail), local triage (a genuine brand message linking
to its official domain is not impersonation), the no-key LLM
fallback, JSON / text reports, the CLI (text, file, URL, `--eml`,
stdin, exit codes), the web UI payload handling (including
pasted raw headers), and the MCP server (initialize, tools/list,
all three tools against the verified examples, JSON-RPC error
codes, garbage input, and a real stdio subprocess round trip),
and the browser extension (manifest/file checks, no-network
guarantees, and — when Node is available — the JS rule-parity
suite, 13 tests scoring identically to Python).

Verified results:

- `examples/phishing_example.txt` — **Likely Phishing, score 66**
  (Lookalike Domain 15, Urgency 16, Impersonation 15,
  Credential Request 20), exit code 2.
- `examples/legit_example.txt` — **Safe, score 0**, no signals,
  exit code 0.
- `https://paypa1.com/login` — **Suspicious, score 25**
  (Lookalike Domain), exit code 1.
- `examples/phishing_email.eml` — **Likely Phishing, score 146**
  (header signals 95 + body signals 51), exit code 2.
- `examples/legit_email.eml` — **Safe, score 0**, no signals,
  exit code 0.

## Project layout

```
detector.py                   # CLI entry point
web.py                        # local web UI (127.0.0.1 only, stdlib only)
mcp_server.py                 # MCP server (stdio JSON-RPC, stdlib only)
browser-extension/            # Chrome/Edge MV3 extension (right-click link check)
  manifest.json               #   permissions: contextMenus/scripting/storage/...
  detector.js                 #   JS port of rules.py + local triage (parity-tested)
  background.js               #   context menus + in-page result card
  popup.html / popup.js       #   toolbar popup: paste link/message to check
  content.js                  #   hover warning for Suspicious+ links
  make_icons.py               #   generates Klein blue shield icon PNGs (stdlib)
  tests/detector.test.js      #   Node parity tests vs Python scores
skills/ai-phish-detector/
  SKILL.md                    # Agent Skill for AI assistants
src/ai_phish_detector/
  detector.py                 # orchestration: score signals, decide verdict
  rules.py                    # text/URL detectors (9 signal types)
  email_headers.py            # .eml parsing + header signals (SPF/DKIM/DMARC, ...)
  report.py                   # text + JSON report rendering
  llm.py                      # LocalTriage (default), NullTriage, OpenAITriage
examples/
  phishing_example.txt        # fictional fake bank message, Likely Phishing (66)
  legit_example.txt           # ordinary order confirmation, Safe (0)
  phishing_email.eml          # fictional spoofed email, Likely Phishing (146)
  legit_email.eml             # ordinary order email, auth pass, Safe (0)
tests/
  test_detector.py            # unittest, stdlib only
  test_email.py               # .eml header analysis tests
  test_web.py                 # web UI payload tests
  test_mcp.py                 # MCP server / JSON-RPC tests
  test_browser_extension.py   # extension files + JS parity (via Node)
```

## Version

- **v0.5.1** — Extension hardening from Dot's test report:
  hover warnings are now off by default with all-sites access as
  an optional permission requested only on opt-in (right-click /
  popup checks use `activeTab` only, nothing injected into pages
  by default); the low band reads “no known risk signals found”
  instead of a Safe endorsement; extension tests are
  self-contained (fixtures in `browser-extension/tests/`) so the
  packaged zip passes standalone. 81 Python tests + 14 Node
  parity tests.
- **v0.5.0** — Browser extension (`browser-extension/`, Chrome /
  Edge Manifest V3): right-click any link (or selected text, or
  the current page) for an in-page result card with score,
  verdict, and per-signal reasons; toolbar popup to paste a
  link/message; optional hover warning that only appears for
  Suspicious-or-worse links. The JS rule engine is a parity-tested
  port of `rules.py` + local triage (same scores: `@` trick 40,
  `paypa1.com` 25, official domain 0, examples 66 / 0). Fully
  local — no network, no data collection, links never fetched.
  Install via Developer mode → Load unpacked. Existing
  message/URL/email scores are unchanged (66 / 0 / 25 / 146 / 0);
  81 Python tests + 13 Node parity tests.
- **v0.4.0** — Deceptive URL detection: the `@` userinfo trick
  (`https://paypal.com@evil.example/login`, where everything
  before the `@` is just a username and the real host follows
  it) now scores High 25 when a brand name is borrowed as the
  decoy — percent-encoded forms included — and Medium 15 for
  any other embedded credentials in a message link. Previously
  such a link scored Safe. Existing example scores are
  unchanged (66 / 0 / 25 / 146 / 0); 76 tests.
- **v0.3.0** — MCP server (`mcp_server.py`): stdio JSON-RPC 2.0,
  standard library only (no `mcp` SDK), exposing `check_message`,
  `check_url`, and `check_email` tools with the same verdicts,
  scores, and safety notes as the CLI. Existing message/URL/email
  scores are unchanged (66 / 0 / 25 / 146 / 0).
- **v0.2.0** — Email header analysis for `.eml` files
  (`--eml`, `--file` auto-detect, pasted raw headers in CLI and
  web UI): sender display-name impersonation, lookalike sender
  domain, Reply-To / Return-Path / Message-ID domain mismatches,
  SPF / DKIM / DMARC results from `Authentication-Results`,
  Received-chain summary, executable-attachment detection, and an
  `email` object in JSON reports. Existing message/URL scores
  are unchanged (66 / 0 / 25).
- **v1 (0.1.0)** — Score-based phishing detection for pasted
  messages and single URLs: 8 signal types, Safe / Suspicious /
  Likely Phishing verdicts, local triage by default, optional
  OpenAI-compatible LLM explanation, text + JSON output, a local
  web UI (`python web.py`), and an Agent Skill
  (`skills/ai-phish-detector/SKILL.md`).

## Roadmap

- Opt-in domain-age / reputation check (needs network; off by default)
- More brands and more impersonation patterns

## Contributors

- KeyStone (VulnDreamer) — project owner, direction and security review
- Muse — built v1 detector, rules, reports, tests, web UI and skill;
  v0.2.0 email header analysis; v0.3.0 MCP server;
  v0.4.0 deceptive-URL detection; v0.5.0 browser extension
