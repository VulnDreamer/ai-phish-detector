"""Report rendering: human-readable text and JSON (v1)."""

from __future__ import annotations

import json


def build_report(result, version="0.1.0"):
    """Build a report dict from a :class:`Result`."""
    data = result.to_dict()
    return {
        "tool": "ai-phish-detector",
        "version": version,
        "verdict": data["verdict"],
        "score": data["score"],
        "advice": data["advice"],
        "signals": data["signals"],
        **({"triage_note": data["triage_note"]} if data.get("triage_note") else {}),
    }


def render_text(report):
    lines = []
    verdict = report["verdict"]
    lines.append(f"AI Phish Detector — {verdict}  (score {report['score']}/100+)")
    lines.append("")
    if verdict == "Safe":
        lines.append(
            "This message looks safe based on these checks. "
            "These checks cannot prove a message is safe — if you "
            "were not expecting it, verify through the organisation's "
            "official site or app."
        )
    else:
        lines.append(report["advice"])
    lines.append("")
    if not report["signals"]:
        lines.append("No phishing signals found.")
        return "\n".join(lines)

    for i, s in enumerate(report["signals"], start=1):
        lines.append(f"[{i}] {s['severity']} (+{s['score']}) — {s['type']}")
        lines.append(f"    {s['title']}")
        lines.append(f"    Why: {s['explanation']}")
        lines.append(f"    What to do: {s['advice']}")
        if s.get("evidence"):
            lines.append(f"    Evidence: {s['evidence']}")
        lines.append("")
    if report.get("triage_note"):
        lines.append(f"Triage: {report['triage_note']}")
    return "\n".join(lines).rstrip() + "\n"


def render_json(report):
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
