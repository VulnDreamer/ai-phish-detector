"""AI phishing detector — v1."""

__version__ = "0.1.0"

from .detector import Result, check, verdict_for_score  # noqa: F401
from .llm import LocalTriage, NullTriage, OpenAITriage, resolve_triage  # noqa: F401
from .report import build_report, render_json, render_text  # noqa: F401
from .rules import Signal, check_text  # noqa: F401
