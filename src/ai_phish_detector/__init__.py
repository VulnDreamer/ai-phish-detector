"""AI phishing detector — v0.5.1 (messages, URLs, .eml headers, MCP server, browser extension)."""

__version__ = "0.5.1"

from .detector import Result, check, check_email, verdict_for_score  # noqa: F401
from .email_headers import EmailInfo, analyze_email, looks_like_email, parse_email  # noqa: F401
from .llm import LocalTriage, NullTriage, OpenAITriage, resolve_triage  # noqa: F401
from .report import build_report, render_json, render_text  # noqa: F401
from .rules import Signal, check_text  # noqa: F401
