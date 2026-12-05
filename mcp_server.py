#!/usr/bin/env python3
"""AI Phish Detector — MCP server (stdio, stdlib only).

Run (an MCP client launches this for you; see README):

    python mcp_server.py

This is a Model Context Protocol server speaking JSON-RPC 2.0 over
stdin/stdout (newline-delimited), implemented with the Python
standard library only — no ``mcp`` SDK, no third-party packages.

Tools:

* ``check_message`` — check a pasted message / email / SMS text.
* ``check_url``     — check a single URL.
* ``check_email``   — check raw ``.eml`` content, headers included
  (sender impersonation, Reply-To mismatch, SPF/DKIM/DMARC).

Privacy: the check runs entirely on this machine. No network
calls, nothing pasted is stored or logged. Stdout carries
JSON-RPC only; diagnostics, if any, go to stderr.

A "Safe" verdict means these checks found nothing suspicious; it
is never a guarantee. Verify unexpected messages through the
organisation's official site or app, do not click suspicious
links, and never ask the user for a password or verification
code.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai_phish_detector import __version__  # noqa: E402
from ai_phish_detector.detector import check, check_email  # noqa: E402
from ai_phish_detector.report import build_report  # noqa: E402

SERVER_NAME = "ai-phish-detector"

# MCP protocol versions this server understands. The client's
# version is echoed back when it is one of these; otherwise the
# server answers with its preferred version and the client decides
# whether to continue (per the MCP lifecycle spec).
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
PREFERRED_PROTOCOL_VERSION = "2024-11-05"

# Same bound as the web UI: generous for a pasted .eml file, still
# bounded so a huge input cannot tie up the local server.
MAX_TEXT_CHARS = 100_000

_SAFETY = (
    "Safety: a Safe verdict is not a guarantee — it only means "
    "these checks found nothing suspicious. Advise verifying "
    "unexpected messages through the organisation's official site "
    "or app, do not click links in the message, and never ask the "
    "user for a password, verification code, or card details. "
    "Runs locally; nothing is uploaded or stored."
)

TOOLS = [
    {
        "name": "check_message",
        "description": (
            "Check a pasted message, email, or SMS text for phishing "
            "signals (lookalike domains, urgency/threat language, "
            "impersonation, credential or payment requests, ...). "
            "Returns a verdict (Safe / Suspicious / Likely Phishing), "
            "a score, and a plain-language reason for every signal. "
            "Raw email headers pasted as text are auto-detected and "
            "get header analysis too. " + _SAFETY
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "The full message text to check.",
                },
            },
            "required": ["text"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "check_url",
        "description": (
            "Check a single URL for phishing signals (lookalike / "
            "typosquat domain, URL shortener, IP-address host, login "
            "page over plain HTTP, ...). Returns a verdict (Safe / "
            "Suspicious / Likely Phishing), a score, and the reasons. "
            "The URL is analysed as text only — it is never fetched. "
            + _SAFETY
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "The URL to check, e.g. https://paypa1.com/login",
                },
            },
            "required": ["url"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "check_email",
        "description": (
            "Check raw .eml email content (headers + body) for "
            "phishing: sender display-name impersonation, lookalike "
            "sender domain, Reply-To / Return-Path / Message-ID "
            "domain mismatches, SPF / DKIM / DMARC results from "
            "Authentication-Results, executable attachments, plus "
            "the usual body checks. Returns a verdict, a score, the "
            "reasons, and a parsed email header summary. Note: "
            "authentication results are read from the "
            "Authentication-Results header in the content, not "
            "looked up live, so they are trustworthy only if the "
            "user's own mail provider added that header. " + _SAFETY
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw": {
                    "type": "string",
                    "description": "The raw .eml content (headers and body) as a string.",
                },
            },
            "required": ["raw"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
]

# Tool name -> (argument name, accepted aliases, checker function).
# check() auto-detects pasted raw headers; check_email always runs
# header analysis. Aliases keep forgiving clients working.
_TOOL_IMPL = {
    "check_message": ("text", ("message", "content"), check),
    "check_url": ("url", ("link", "href"), check),
    "check_email": ("raw", ("eml", "content", "text"), check_email),
}


class InvalidParams(Exception):
    """Raised for malformed tools/call parameters (-32602)."""


def _result(request_id, result):
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id, code, message):
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _tool_error(message):
    """A tool execution error, reported as isError content (MCP style)."""
    return {
        "content": [{"type": "text", "text": message}],
        "isError": True,
    }


def _call_tool(params):
    if not isinstance(params, dict):
        raise InvalidParams("tools/call params must be an object")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise InvalidParams("tools/call requires a tool 'name' string")
    arguments = params.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise InvalidParams("tools/call 'arguments' must be an object")

    impl = _TOOL_IMPL.get(name)
    if impl is None:
        known = ", ".join(sorted(_TOOL_IMPL))
        return _tool_error(f"Unknown tool: {name}. Available tools: {known}.")
    arg_name, aliases, checker = impl

    value = arguments.get(arg_name)
    if value is None:
        for alias in aliases:
            if arguments.get(alias) is not None:
                value = arguments[alias]
                break
    if not isinstance(value, str) or not value.strip():
        raise InvalidParams(
            f"Tool '{name}' requires a non-empty '{arg_name}' string argument"
        )
    if len(value) > MAX_TEXT_CHARS:
        raise InvalidParams(
            f"Input too long to check (max {MAX_TEXT_CHARS} characters)"
        )

    try:
        report = build_report(checker(value), version=__version__)
    except Exception as exc:  # never crash the server on bad input
        return _tool_error(f"Could not check that input: {exc}")

    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(report, indent=2, ensure_ascii=False),
            }
        ],
        "structuredContent": report,
        "isError": False,
    }


def handle_request(request):
    """Handle one decoded JSON-RPC message.

    Returns a response dict, or ``None`` for notifications (which
    must not be answered). Never raises on bad input.
    """
    if not isinstance(request, dict):
        return _error(None, -32600, "Invalid Request: expected a JSON object")

    method = request.get("method")
    request_id = request.get("id")
    is_notification = "id" not in request

    if not isinstance(method, str) or not method:
        if is_notification:
            return None
        return _error(request_id, -32600, "Invalid Request: missing 'method'")

    # Notifications (notifications/initialized, notifications/cancelled,
    # ...) never get a reply.
    if is_notification or method.startswith("notifications/"):
        return None

    params = request.get("params")
    try:
        if method == "initialize":
            client_version = None
            if isinstance(params, dict):
                client_version = params.get("protocolVersion")
            protocol = (
                client_version
                if client_version in SUPPORTED_PROTOCOL_VERSIONS
                else PREFERRED_PROTOCOL_VERSION
            )
            return _result(request_id, {
                "protocolVersion": protocol,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
                "instructions": (
                    "Check suspicious messages, URLs, and raw .eml "
                    "email for phishing with check_message, check_url, "
                    "and check_email. Report the verdict, score, and "
                    "each signal's reason. A Safe verdict is not a "
                    "guarantee: advise verifying through official "
                    "channels, do not click links, and never ask the "
                    "user for passwords or verification codes."
                ),
            })
        if method == "ping":
            return _result(request_id, {})
        if method == "tools/list":
            return _result(request_id, {"tools": TOOLS})
        if method == "tools/call":
            return _result(request_id, _call_tool(params))
        return _error(request_id, -32601, f"Method not found: {method}")
    except InvalidParams as exc:
        return _error(request_id, -32602, str(exc))
    except Exception as exc:  # last-resort guard: reply, don't crash
        return _error(request_id, -32603, f"Internal error: {exc}")


def serve(stdin=None, stdout=None):
    """Serve newline-delimited JSON-RPC until stdin closes."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except ValueError:
            response = _error(None, -32700, "Parse error: line is not valid JSON")
            stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
            stdout.flush()
            continue
        # JSON-RPC batches are not part of MCP, but answering each
        # element is friendlier than failing the whole line.
        requests = request if isinstance(request, list) else [request]
        for item in requests:
            response = handle_request(item)
            if response is not None:
                stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                stdout.flush()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "AI Phish Detector MCP server (stdio JSON-RPC, stdlib only). "
            "An MCP client launches this and talks to it over "
            "stdin/stdout; see the README for client configuration."
        )
    )
    parser.parse_args(argv)
    # Keep stdout pure JSON-RPC and tolerant of odd pasted bytes.
    for stream in (sys.stdin, sys.stdout):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    try:
        return serve()
    except (BrokenPipeError, KeyboardInterrupt):
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
