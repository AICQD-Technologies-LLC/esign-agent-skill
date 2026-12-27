"""MCP JSON-RPC 2.0 server protocol tests."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from esign_skill import ESignClient, ESignConfig, ESignToolbox
from esign_skill.mcp_server import ESignMCPServer

EXPECTED_13_TOOLS = {
    "upload_document",
    "analyze_document",
    "configure_signature_fields",
    "add_signers",
    "create_signature_request",
    "send_signature_request",
    "get_signature_status",
    "send_reminder",
    "cancel_signature_request",
    "download_signed_document",
    "download_audit_certificate",
    "create_template",
    "list_documents",
}


class _ApprovalHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        body = json.dumps(
            {
                "approval_id": "apr_mcp_1",
                "approval_url": "https://sign.example.com/settings?approval=apr_mcp_1",
                "content_hash": "h1",
                "expires_at": "2027-01-01T00:00:00Z",
                "summary": {"request_id": "req_99"},
            }
        ).encode()
        self.send_response(201)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestMCPServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.http = HTTPServer(("127.0.0.1", 0), _ApprovalHandler)
        cls.port = cls.http.server_address[1]
        cls.th = threading.Thread(target=cls.http.serve_forever, daemon=True)
        cls.th.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.http.shutdown()
        cls.http.server_close()

    def setUp(self) -> None:
        tb = ESignToolbox(
            ESignClient(ESignConfig(api_base_url=f"http://127.0.0.1:{self.port}/api/v1", api_key="k"))
        )
        self.server = ESignMCPServer(tb)

    def test_initialize_and_tools_list(self) -> None:
        init_resp = self.server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "esign-agent")

        list_resp = self.server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_resp is not None
        names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(names, EXPECTED_13_TOOLS)

    def test_notification_returns_none(self) -> None:
        self.assertIsNone(self.server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_tools_call_human_approval_gate_over_mcp(self) -> None:
        resp = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "send_signature_request", "arguments": {"request_id": "req_99"}},
            }
        )
        assert resp is not None
        self.assertTrue(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertTrue(payload["confirmation_required"])
        self.assertIsNone(payload["confirmation_token"])
        self.assertEqual(payload["data"]["approval_id"], "apr_mcp_1")

    def test_stdio_subprocess_roundtrip(self) -> None:
        pkg_root = Path(__file__).resolve().parent.parent
        requests_text = (
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}) + "\n"
        )
        proc = subprocess.run(
            [sys.executable, "-m", "esign_skill.mcp_server"],
            input=requests_text,
            text=True,
            capture_output=True,
            cwd=str(pkg_root),
            timeout=15,
            check=True,
        )
        lines = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[1]["result"], {})
        self.assertEqual(len(lines[2]["result"]["tools"]), 13)


if __name__ == "__main__":
    unittest.main()
