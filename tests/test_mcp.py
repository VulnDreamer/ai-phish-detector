"""Tests for the MCP server (v0.5.0, stdlib unittest only).

Covers the JSON-RPC handler directly (``handle_request``), the
line-based ``serve`` loop with bad input, and a real subprocess
smoke test over stdin/stdout — the actual MCP stdio transport.
"""

import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import mcp_server  # noqa: E402
from ai_phish_detector import __version__  # noqa: E402


def rpc(method, params=None, request_id=1):
    request = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        request["params"] = params
    return mcp_server.handle_request(request)


def call_tool(name, arguments, request_id=1):
    return rpc("tools/call", {"name": name, "arguments": arguments}, request_id)


def tool_report(response):
    """Extract the report dict from a successful tools/call response."""
    result = response["result"]
    assert not result["isError"], result
    # structuredContent and the text content must agree.
    text_report = json.loads(result["content"][0]["text"])
    assert text_report == result["structuredContent"]
    return result["structuredContent"]


class TestInitializeAndDiscovery(unittest.TestCase):
    def test_initialize_echoes_supported_protocol(self):
        response = rpc("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "0"},
        })
        result = response["result"]
        self.assertEqual(response["id"], 1)
        self.assertEqual(result["protocolVersion"], "2024-11-05")
        self.assertIn("tools", result["capabilities"])
        self.assertEqual(result["serverInfo"]["name"], "ai-phish-detector")
        self.assertEqual(result["serverInfo"]["version"], __version__)
        self.assertEqual(__version__, "0.5.0")

    def test_initialize_unknown_protocol_falls_back(self):
        response = rpc("initialize", {"protocolVersion": "1999-01-01"})
        self.assertEqual(response["result"]["protocolVersion"], "2024-11-05")
        # No params at all must not crash either.
        response = rpc("initialize")
        self.assertEqual(response["result"]["protocolVersion"], "2024-11-05")

    def test_notifications_get_no_reply(self):
        self.assertIsNone(mcp_server.handle_request(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertIsNone(mcp_server.handle_request(
            {"jsonrpc": "2.0", "method": "notifications/cancelled",
             "params": {"requestId": 1}}))

    def test_ping(self):
        response = rpc("ping", {}, request_id=7)
        self.assertEqual(response, {"jsonrpc": "2.0", "id": 7, "result": {}})

    def test_tools_list_three_tools_with_safety_notes(self):
        tools = rpc("tools/list")["result"]["tools"]
        self.assertEqual(
            [t["name"] for t in tools],
            ["check_message", "check_url", "check_email"],
        )
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertTrue(tool["inputSchema"]["required"])
            # Safety boundaries ride along in every description.
            self.assertIn("not a guarantee", tool["description"])
            self.assertIn("never ask the user for a password",
                          tool["description"])
            self.assertIn("do not click", tool["description"])


class TestToolCalls(unittest.TestCase):
    def test_check_message_phishing_example(self):
        text = (ROOT / "examples" / "phishing_example.txt").read_text(
            encoding="utf-8")
        report = tool_report(call_tool("check_message", {"text": text}))
        self.assertEqual(report["verdict"], "Likely Phishing")
        self.assertGreaterEqual(report["score"], 50)
        self.assertEqual(report["score"], 66)
        self.assertTrue(report["signals"])

    def test_check_message_legit_example_safe_zero(self):
        text = (ROOT / "examples" / "legit_example.txt").read_text(
            encoding="utf-8")
        report = tool_report(call_tool("check_message", {"text": text}))
        self.assertEqual(report["verdict"], "Safe")
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["signals"], [])

    def test_check_url_lookalike_suspicious_25(self):
        report = tool_report(call_tool(
            "check_url", {"url": "https://paypa1.com/login"}))
        self.assertEqual(report["verdict"], "Suspicious")
        self.assertEqual(report["score"], 25)

    def test_check_email_phishing_eml(self):
        raw = (ROOT / "examples" / "phishing_email.eml").read_text(
            encoding="utf-8")
        report = tool_report(call_tool("check_email", {"raw": raw}))
        self.assertEqual(report["verdict"], "Likely Phishing")
        self.assertEqual(report["score"], 146)
        self.assertEqual(report["email"]["from"], "security@paypa1.com")
        self.assertEqual(report["email"]["authentication"]["dmarc"], "fail")

    def test_check_email_legit_eml_safe_zero(self):
        raw = (ROOT / "examples" / "legit_email.eml").read_text(
            encoding="utf-8")
        report = tool_report(call_tool("check_email", {"raw": raw}))
        self.assertEqual(report["verdict"], "Safe")
        self.assertEqual(report["score"], 0)


class TestErrorsNeverCrash(unittest.TestCase):
    def test_unknown_method_is_minus_32601(self):
        response = rpc("resources/list", {}, request_id=3)
        self.assertEqual(response["id"], 3)
        self.assertEqual(response["error"]["code"], -32601)

    def test_invalid_params_is_minus_32602(self):
        for params in (
            {"name": "check_message", "arguments": {}},          # missing text
            {"name": "check_message", "arguments": {"text": "  "}},
            {"name": "check_url", "arguments": {"url": 42}},     # wrong type
            {"arguments": {"text": "hi"}},                       # missing name
            {"name": "check_message", "arguments": "hi"},        # not an object
            None,                                                # no params
        ):
            response = rpc("tools/call", params)
            self.assertEqual(response["error"]["code"], -32602, params)

    def test_unknown_tool_is_iserror_content(self):
        response = call_tool("check_everything", {"text": "hi"})
        result = response["result"]
        self.assertTrue(result["isError"])
        self.assertIn("Unknown tool", result["content"][0]["text"])
        self.assertIn("check_message", result["content"][0]["text"])

    def test_serve_survives_garbage_lines(self):
        lines = "\n".join([
            "this is not json",
            "",
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
            json.dumps(["not", "a", "request"]),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        ]) + "\n"
        out = io.StringIO()
        self.assertEqual(mcp_server.serve(io.StringIO(lines), out), 0)
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        # Parse error, ping, three invalid-request errors, ping.
        # The notification and the blank line get no reply.
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertIsNone(responses[0]["id"])
        self.assertEqual(responses[1], {"jsonrpc": "2.0", "id": 1, "result": {}})
        self.assertEqual(
            [r["error"]["code"] for r in responses[2:5]], [-32600] * 3)
        self.assertEqual(responses[5], {"jsonrpc": "2.0", "id": 2, "result": {}})


class TestStdioSubprocess(unittest.TestCase):
    def test_real_stdio_round_trip(self):
        phishing = (ROOT / "examples" / "phishing_example.txt").read_text(
            encoding="utf-8")
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                        "clientInfo": {"name": "test", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "check_message",
                        "arguments": {"text": phishing}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "check_url",
                        "arguments": {"url": "https://paypa1.com/login"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "ping"},
        ]
        proc = subprocess.run(
            [sys.executable, str(ROOT / "mcp_server.py")],
            input="\n".join(json.dumps(r) for r in requests) + "\n",
            capture_output=True, text=True, cwd=ROOT, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # Every stdout line must parse as JSON; the notification
        # produces no line, so 6 requests -> 5 responses.
        responses = [json.loads(line)
                     for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5])
        self.assertEqual(
            responses[0]["result"]["serverInfo"]["version"], "0.5.0")
        self.assertEqual(len(responses[1]["result"]["tools"]), 3)
        report = tool_report(responses[2])
        self.assertEqual((report["verdict"], report["score"]),
                         ("Likely Phishing", 66))
        report = tool_report(responses[3])
        self.assertEqual((report["verdict"], report["score"]),
                         ("Suspicious", 25))
        self.assertEqual(responses[4]["result"], {})


if __name__ == "__main__":
    unittest.main()
