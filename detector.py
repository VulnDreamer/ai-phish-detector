#!/usr/bin/env python3
"""AI Phish Detector — v1 CLI.

Usage:
    python detector.py "Your account will be closed, verify at https://..."
    python detector.py --url https://paypa1.com/login
    python detector.py --file examples/phishing_example.txt
    echo "suspicious message" | python detector.py
    python detector.py "message" --json
    python detector.py "message" --llm

Paste a message, email, or SMS (or a single URL with --url) and
get a verdict: Safe / Suspicious / Likely Phishing, with a score
and a plain-language reason for each signal.

No API key is needed by default: v1 uses local heuristic rules
plus a local, no-network triage (see src/ai_phish_detector/llm.py).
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
from ai_phish_detector.detector import check  # noqa: E402
from ai_phish_detector.llm import resolve_triage  # noqa: E402
from ai_phish_detector.report import build_report, render_json, render_text  # noqa: E402

EXIT_CODES = {"Safe": 0, "Suspicious": 1, "Likely Phishing": 2}


def _read_input(args):
    """Return the text to check, from --url / --file / arg / stdin."""
    if args.url:
        return args.url
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            raise FileNotFoundError(f"no such file: {args.file}")
        return path.read_text(encoding="utf-8")
    if args.text:
        return args.text
    if not sys.stdin.isatty():
        data = sys.stdin.read()
        if data.strip():
            return data
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AI phishing detector (v1, local rules, no API key by default)"
    )
    parser.add_argument("text", nargs="?", help="Message, email, or SMS text to check")
    parser.add_argument("--file", default=None, metavar="FILE",
                        help="Read the message from FILE")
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
        text = _read_input(args)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if text is None:
        parser.print_usage(sys.stderr)
        print("error: paste a message, or use --file / --url, or pipe text on stdin",
              file=sys.stderr)
        return 2

    triage = resolve_triage(use_llm=args.llm, no_llm=args.no_llm)
    result = check(text, triage=triage)
    report = build_report(result, version=__version__)
    output = render_json(report) if args.json else render_text(report)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        print(output, end="" if output.endswith("\n") else "\n")

    return EXIT_CODES[report["verdict"]]


if __name__ == "__main__":
    raise SystemExit(main())
