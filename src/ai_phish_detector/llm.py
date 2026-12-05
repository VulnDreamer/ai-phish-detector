"""Local / LLM explanation for v1.

Triage interface (all classes share it):

    triage(signals, text) -> (signals, triage_note)

Return the (possibly changed) signal list and a short note, or
``("", )`` for no note.

Three classes:

* ``NullTriage`` -- keep every rule signal unchanged. Use with
  ``--no-llm``.
* ``LocalTriage`` -- **the default.** No network, no API key. It
  drops a signal only when the message itself proves it wrong:
  an Impersonation signal is dropped when the message links to the
  claimed brand's *exact* official domain (a genuine PayPal mail
  linking to paypal.com is not impersonation), and an Urgency
  signal is dropped when the message explicitly says no action is
  needed. Anything it cannot prove safe is kept, so it is safe as
  a default.
* ``OpenAITriage`` -- optional OpenAI-compatible explanation,
  stdlib ``urllib`` only. Reads the API key ONLY from the
  environment (``AI_PHISH_DETECTOR_LLM_API_KEY`` or
  ``OPENAI_API_KEY``), plus optional
  ``AI_PHISH_DETECTOR_LLM_MODEL`` and
  ``AI_PHISH_DETECTOR_LLM_BASE_URL`` (default
  ``https://api.openai.com/v1``). No key / any error -> it behaves
  exactly like ``LocalTriage`` and never fails the check.

Wiring: ``check(..., triage=...)``. The CLI enables OpenAI
explanation with ``--llm`` or ``AI_PHISH_DETECTOR_LLM=1``;
without it the default is ``LocalTriage``. ``--no-llm`` forces
``NullTriage`` (raw rule signals).

Secrets are never logged and never written to a file.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .rules import BRANDS, _hostname, _is_official_domain, extract_urls


class NullTriage:
    """Keep every rule signal unchanged."""

    def triage(self, signals, text):
        return signals, ""


class LocalTriage:
    """No-network triage: drop signals the message itself disproves."""

    def triage(self, signals, text):
        kept = []
        dropped = []
        urls = extract_urls(text)
        hosts = [_hostname(u) for u in urls]
        lowered = (text or "").lower()

        for signal in signals:
            if signal.signal_type == "Impersonation":
                # Genuine message: it names a brand and links to that
                # brand's exact official domain.
                if any(
                    _is_official_domain(h, brand)
                    for brand in BRANDS
                    for h in hosts
                    if brand in lowered
                ):
                    dropped.append("Impersonation")
                    continue
            if signal.signal_type == "Urgency / Threat Language":
                if "no action is required" in lowered or "no action needed" in lowered:
                    dropped.append("Urgency / Threat Language")
                    continue
            kept.append(signal)

        note = ""
        if dropped:
            note = (
                "Local triage: dropped " + ", ".join(dropped) +
                " — the message itself shows the signal does not apply."
            )
        return kept, note


class OpenAITriage:
    """Optional OpenAI-compatible explanation (stdlib urllib only).

    No API key -> behaves like LocalTriage. Any network / parse
    error -> returns the local result unchanged. It never raises.
    """

    def __init__(self, api_key=None, model=None, base_url=None, timeout=10):
        self.api_key = api_key or os.environ.get("AI_PHISH_DETECTOR_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
        self.model = model or os.environ.get("AI_PHISH_DETECTOR_LLM_MODEL", "gpt-4o-mini")
        self.base_url = (base_url or os.environ.get("AI_PHISH_DETECTOR_LLM_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.timeout = timeout
        self._local = LocalTriage()

    def triage(self, signals, text):
        kept, note = self._local.triage(signals, text)
        if not self.api_key:
            return kept, note
        try:
            extra = self._ask_llm(kept, text)
        except Exception:
            return kept, note
        if extra:
            note = (note + " " if note else "") + f"LLM explanation: {extra}"
        return kept, note

    def _ask_llm(self, signals, text):
        summary = "; ".join(
            f"{s.signal_type} ({s.score} pts): {s.explanation}" for s in signals
        ) or "no signals"
        prompt = (
            "You are a security assistant explaining a phishing check "
            "to a non-technical user. Reply with JSON only: "
            '{"explanation": "two short plain-language sentences"}. '
            f"Signals found: {summary}. "
            "Do not invent new facts about the message."
        )
        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        content = payload["choices"][0]["message"]["content"]
        data = json.loads(content[content.find("{"): content.rfind("}") + 1])
        return str(data.get("explanation", "")).strip()


def resolve_triage(use_llm=False, no_llm=False):
    """Choose a triage from CLI flags / env.

    ``--no-llm`` wins over ``--llm``. Otherwise ``--llm`` or
    ``AI_PHISH_DETECTOR_LLM=1`` selects OpenAITriage (which falls
    back to local triage when no key is set); the default is
    LocalTriage.
    """
    if no_llm:
        return NullTriage()
    if use_llm or os.environ.get("AI_PHISH_DETECTOR_LLM") == "1":
        return OpenAITriage()
    return LocalTriage()
