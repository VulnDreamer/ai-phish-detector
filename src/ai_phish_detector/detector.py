"""Orchestration: score signals, decide a verdict.

Verdicts (documented in the README):

* 0-19   Safe — nothing suspicious found by these checks.
* 20-49  Suspicious — some phishing signals; check before acting.
* 50+    Likely Phishing — several strong signals together.

A verdict is always phrased as what these checks found, never as
a guarantee: "looks safe based on these checks" / "likely
phishing". No network call is made here; the only network use in
the whole project is the opt-in LLM explanation in ``llm.py``.
"""

from __future__ import annotations

from .email_headers import analyze_email, looks_like_email
from .llm import LocalTriage
from .rules import check_text

SAFE_MAX = 19
SUSPICIOUS_MAX = 49

VERDICT_ADVICE = {
    "Safe": (
        "Nothing in this message tripped the checks. It looks safe "
        "based on these checks — but these checks cannot prove a "
        "message is safe, so stay cautious: if you were not expecting "
        "it, verify through the organisation's official site or app."
    ),
    "Suspicious": (
        "Something here looks off. Do not click any link or enter "
        "details yet. Check the sender and the link through the "
        "organisation's official site or app first."
    ),
    "Likely Phishing": (
        "Several phishing signals are present together. Do not click "
        "any link, do not log in, and do not send a password, code, "
        "or payment details. If it claims to be your bank or a "
        "delivery company, contact them through their official app "
        "or site."
    ),
}


class Result:
    """The outcome of checking one message or URL."""

    def __init__(self, text, signals, verdict, score, triage_note="", email=None):
        self.text = text
        self.signals = signals
        self.verdict = verdict
        self.score = score
        self.triage_note = triage_note
        # EmailInfo when the input was an email (.eml / raw headers),
        # else None. Its summary joins the report as "email".
        self.email = email

    def to_dict(self):
        d = {
            "verdict": self.verdict,
            "score": self.score,
            "advice": VERDICT_ADVICE[self.verdict],
            "signals": [s.to_dict() for s in self.signals],
        }
        if self.email is not None:
            d["email"] = self.email.to_dict()
        if self.triage_note:
            d["triage_note"] = self.triage_note
        return d


def verdict_for_score(score):
    if score <= SAFE_MAX:
        return "Safe"
    if score <= SUSPICIOUS_MAX:
        return "Suspicious"
    return "Likely Phishing"


def check(text, triage=None):
    """Check ``text`` and return a :class:`Result`.

    ``triage`` defaults to :class:`LocalTriage` (no network, no key).
    Pass a ``NullTriage`` to see the raw rule signals.

    If ``text`` starts with a block of email headers (raw ``.eml``
    content pasted in), it is checked as an email instead: header
    signals (sender impersonation, Reply-To mismatch, SPF / DKIM /
    DMARC failures, ...) plus the body rules. See
    :func:`check_email`.
    """
    if isinstance(text, str) and looks_like_email(text):
        return check_email(text, triage=triage)
    if triage is None:
        triage = LocalTriage()
    signals = check_text(text)
    signals, triage_note = triage.triage(signals, text)
    score = sum(s.score for s in signals)
    return Result(text, signals, verdict_for_score(score), score,
                  triage_note=triage_note or "")


def check_email(raw, triage=None):
    """Check a raw email (``.eml`` content, ``str`` or ``bytes``).

    Header signals and body signals are scored together; the
    parsed headers are attached to the result as ``result.email``
    and appear in reports under ``"email"``.
    """
    if triage is None:
        triage = LocalTriage()
    info, signals = analyze_email(raw)
    # Triage sees the subject + body (what a reader sees), not the
    # raw headers, so a brand name in the From display name cannot
    # make a genuine-link check pass or fail by itself.
    signals, triage_note = triage.triage(signals, info.rules_text())
    score = sum(s.score for s in signals)
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return Result(text, signals, verdict_for_score(score), score,
                  triage_note=triage_note or "", email=info)
