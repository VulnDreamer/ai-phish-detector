#!/usr/bin/env python3
"""AI Phish Detector — CLI (v0.2.0).

Usage:
    python detector.py "Your account will be closed, verify at https://..."
    python detector.py --url https://paypa1.com/login
    python detector.py --file examples/phishing_example.txt
    python detector.py --eml examples/phishing_email.eml
    echo "suspicious message" | python detector.py
    python detector.py "message" --json
    python detector.py "message" --llm

Paste a message, email, or SMS (or a single URL with --url) and
get a verdict: Safe / Suspicious / Likely Phishing, with a score
and a plain-language reason for each signal.

With --eml (or --file on a .eml file, or pasted raw headers) the
email headers are analysed too: sender display-name impersonation,
lookalike sender domain, Reply-To / Return-Path / Message-ID
domain mismatches, and the SPF / DKIM / DMARC results recorded in
Authentication-Results, on top of the usual body checks.

No API key is needed by default: local heuristic rules plus a
local, no-network triage (see src/ai_phish_detector/llm.py).
Nothing is uploaded in default mode — the check runs entirely on
your machine.

LLM explanation is opt-in: --llm or AI_PHISH_DETECTOR_LLM=1
enables an OpenAI-compatible explanation, which reads its key only
from the environment (AI_PHISH_DETECTOR_LLM_API_KEY or
OPENAI_API_KEY) and falls back to local triage when no key is set.
--no-llm shows raw rule signals.

Exit codes: 0 Safe, 1 Suspicious, 2 Likely Phishing.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai_phish_detector import __version__  # noqa: E402
from ai_phish_detector.detector import check, check_email  # noqa: E402
from ai_phish_detector.llm import resolve_triage  # noqa: E402
from ai_phish_detector.report import build_report, render_json, render_text  # noqa: E402

EXIT_CODES = {"Safe": 0, "Suspicious": 1, "Likely Phishing": 2}


def _read_input(args):
    """Return ``(payload, is_email)`` from --eml/--url/--file/arg/stdin.

    ``payload`` is bytes for email files (so 8-bit headers and
    charsets parse correctly) and text otherwise. A ``--file``
    ending in ``.eml`` is treated as email; pasted text that
    starts with email headers is auto-detected inside ``check``.
    """
    if args.eml:
        path = Path(args.eml)
        if not path.is_file():
            raise FileNotFoundError(f"no such file: {args.eml}")
        return path.read_bytes(), True
    if args.url:
        return args.url, False
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            raise FileNotFoundError(f"no such file: {args.file}")
        if path.suffix.lower() == ".eml":
            return path.read_bytes(), True
        return path.read_text(encoding="utf-8", errors="replace"), False
    if args.text:
        return args.text, False
    if not sys.stdin.isatty():
        data = sys.stdin.read()
        if data.strip():
            return data, False
    return None, False


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AI phishing detector (v0.2.0, local rules, no API key by default)"
    )
    parser.add_argument("text", nargs="?", help="Message, email, or SMS text to check")
    parser.add_argument("--file", default=None, metavar="FILE",
                        help="Read the message from FILE (.eml files get header analysis)")
    parser.add_argument("--eml", default=None, metavar="FILE",
                        help="Check an .eml email file, including header analysis "
                             "(sender, Reply-To, SPF/DKIM/DMARC)")
    parser.add_argument("--url", default=None, metavar="URL",
                        help="Check a single URL instead of a message")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of text")
    parser.add_argument("--output", help="Write the report to FILE instead of stdout")
    parser.add_argument("--llm", action="store_true",
                        help="Enable OpenAI-compatible LLM explanation (needs API key in env; falls back to local without one)")
    parser.add_argument("--no-llm", action="store_true",
                        help="Disable all triage, show raw rule signals")
    args = parser.parse_args(argv)

    try:
        text, is_email = _read_input(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if text is None:
        parser.print_usage(sys.stderr)
        print("error: paste a message, or use --file / --eml / --url, or pipe text on stdin",
              file=sys.stderr)
        return 2

    triage = resolve_triage(use_llm=args.llm, no_llm=args.no_llm)
    result = check_email(text, triage=triage) if is_email else check(text, triage=triage)
    report = build_report(result, version=__version__)
    output = render_json(report) if args.json else render_text(report)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        print(output, end="" if output.endswith("\n") else "\n")

    return EXIT_CODES[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
