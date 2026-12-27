"""End-to-end tests for REST client, retries, idempotency, server-side approval gate, and all 13 tools."""

from __future__ import annotations

import hashlib
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from esign_skill import ESignClient, ESignConfig, ESignToolbox


class _MockState:
    def __init__(self) -> None:
        self.requests_seen: List[Dict[str, Any]] = []
        self.fail_next_get_count = 0
        self.status_by_id: Dict[str, str] = {"req_1": "draft"}


def _make_handler(state: _MockState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length else b""
            if not raw:
                return {}
            try:
                return json.loads(raw.decode("utf-8"))
            except Exception:
                return {"raw_len": len(raw)}

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _record(self, method: str) -> None:
            state.requests_seen.append(
                {
                    "method": method,
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "idempotency_key": self.headers.get("Idempotency-Key"),
                }
            )

        def do_POST(self) -> None:  # noqa: N802
            self._record("POST")
            path = urlparse(self.path).path
            body = self._read_json()

            if path == "/api/v1/approvals":
                self._send_json(
                    201,
                    {
                        "approval_id": "apr_mock_1",
                        "approval_url": "https://sign.example.com/settings?approval=apr_mock_1",
                        "content_hash": "hash_123",
                        "expires_at": "2027-01-01T00:00:00Z",
                        "summary": {"action": body.get("action"), "request_id": body.get("request_id")},
                    },
                )
                return

            if path == "/api/v1/documents":
                self._send_json(
                    201,
                    {
                        "document_id": "doc_1",
                        "title": body.get("title", "NDA"),
                        "sha256": "abc123",
                        "page_count": 1,
                        "created_at": "2026-12-26T00:00:00Z",
                    },
                )
                return

            if path == "/api/v1/documents/doc_1/analyze":
                self._send_json(
                    200,
                    {
                        "document_id": "doc_1",
                        "page_count": 1,
                        "analyzer_used": "deterministic_pdf",
                        "untrusted_content": True,
                        "suggested_fields": [
                            {
                                "field_id": "f1",
                                "field_type": "signature",
                                "page": 1,
                                "x": 100,
                                "y": 500,
                                "width": 180,
                                "height": 34,
                            }
                        ],
                    },
                )
                return

            if path == "/api/v1/signature-requests":
                state.status_by_id["req_1"] = "draft"
                self._send_json(
                    201,
                    {
                        "request_id": "req_1",
                        "document_id": body.get("document_id"),
                        "title": body.get("title"),
                        "status": "draft",
                        "workflow_mode": body.get("workflow_mode", "sequential"),
                        "signers": body.get("signers", []),
                        "created_at": "2026-12-26T00:00:00Z",
                    },
                )
                return

            if path == "/api/v1/signature-requests/req_1/send":
                state.status_by_id["req_1"] = "sent"
                self._send_json(
                    200,
                    {
                        "request_id": "req_1",
                        "title": "Employee NDA",
                        "status": "sent",
                        "workflow_mode": "sequential",
                        "signers": [],
                        "created_at": "2026-12-26T00:00:00Z",
                    },
                )
                return

            if path == "/api/v1/signature-requests/req_1/remind":
                self._send_json(
                    200,
                    {
                        "request_id": "req_1",
                        "reminded_signer_ids": ["s1"],
                        "sent_at": "2026-12-26T01:00:00Z",
                    },
                )
                return

            if path == "/api/v1/signature-requests/req_1/cancel":
                state.status_by_id["req_1"] = "canceled"
                self._send_json(
                    200,
                    {
                        "request_id": "req_1",
                        "title": "Employee NDA",
                        "status": "canceled",
                        "workflow_mode": "sequential",
                        "signers": [],
                        "created_at": "2026-12-26T00:00:00Z",
                    },
                )
                return

            if path == "/api/v1/templates":
                self._send_json(
                    201,
                    {
                        "template_id": "tpl_1",
                        "name": body.get("name"),
                        "document_id": body.get("document_id"),
                        "roles": body.get("roles"),
                        "fields": body.get("fields"),
                        "created_at": "2026-12-26T00:00:00Z",
                    },
                )
                return

            self._send_json(404, {"message": f"Not found: {path}"})

        def do_PUT(self) -> None:  # noqa: N802
            self._record("PUT")
            path = urlparse(self.path).path
            body = self._read_json()

            if path == "/api/v1/documents/doc_1/fields":
                self._send_json(200, {"document_id": "doc_1", "fields": body.get("fields", [])})
                return

            if path == "/api/v1/signature-requests/req_1/signers":
                self._send_json(
                    200,
                    {
                        "request_id": "req_1",
                        "title": "Employee NDA",
                        "status": state.status_by_id.get("req_1", "draft"),
                        "workflow_mode": body.get("workflow_mode", "sequential"),
                        "signers": body.get("signers", []),
                        "created_at": "2026-12-26T00:00:00Z",
                    },
                )
                return

            self._send_json(404, {"message": f"Not found: {path}"})

        def do_GET(self) -> None:  # noqa: N802
            self._record("GET")
            path = urlparse(self.path).path

            if state.fail_next_get_count > 0:
                state.fail_next_get_count -= 1
                self._send_json(503, {"message": "temporary outage"})
                return

            if path == "/api/v1/signature-requests/req_1":
                self._send_json(
                    200,
                    {
                        "request_id": "req_1",
                        "title": "Employee NDA",
                        "status": state.status_by_id.get("req_1", "draft"),
                        "workflow_mode": "sequential",
                        "signers": [],
                        "created_at": "2026-12-26T00:00:00Z",
                    },
                )
                return

            if path in {
                "/api/v1/signature-requests/req_1/document",
                "/api/v1/signature-requests/req_1/audit-certificate",
            }:
                pdf_bytes = b"%PDF-1.7\nsigned-mock\n%%EOF"
                digest = hashlib.sha256(pdf_bytes).hexdigest()
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("X-Content-SHA256", digest)
                self.send_header("Content-Length", str(len(pdf_bytes)))
                self.end_headers()
                self.wfile.write(pdf_bytes)
                return

            if path == "/api/v1/documents":
                self._send_json(200, {"items": [{"request_id": "req_1", "status": "sent"}], "total": 1})
                return

            self._send_json(404, {"message": f"Not found: {path}"})

    return Handler


class TestClientAndAll13Tools(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.state = _MockState()
        cls.server = HTTPServer(("127.0.0.1", 0), _make_handler(cls.state))
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}/api/v1"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.state.requests_seen.clear()
        self.state.fail_next_get_count = 0
        self.state.status_by_id["req_1"] = "draft"

    def test_all_13_tools_end_to_end_and_human_approval_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = ESignConfig(
                api_base_url=self.base_url,
                auth_mode="bearer",
                api_key="test-token",
                max_retries=2,
                backoff_base_seconds=0.01,
                allowed_upload_dir=Path(tmp),
                allow_private_urls=True,
            )
            toolbox = ESignToolbox(ESignClient(config))

            pdf_path = Path(tmp) / "nda.pdf"
            pdf_path.write_bytes(b"%PDF-1.7\nhello\n%%EOF")

            # 1. upload_document
            res = toolbox.call_tool("upload_document", {"source": str(pdf_path), "title": "Mutual NDA"})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["data"]["document_id"], "doc_1")

            # 2. analyze_document (remote)
            res = toolbox.call_tool("analyze_document", {"document_id": "doc_1"})
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["untrusted_content"])

            # 3. configure_signature_fields
            fields = [
                {
                    "field_id": "sig_1",
                    "field_type": "signature",
                    "page": 1,
                    "x": 100,
                    "y": 500,
                    "width": 180,
                    "height": 34,
                }
            ]
            res = toolbox.call_tool("configure_signature_fields", {"document_id": "doc_1", "fields": fields})
            self.assertTrue(res["ok"], res)

            # 4. create_signature_request
            res = toolbox.call_tool(
                "create_signature_request",
                {
                    "document_id": "doc_1",
                    "title": "Employee NDA",
                    "workflow_mode": "sequential",
                    "reminder_policy": {"enabled": True, "first_reminder_days": 3},
                },
            )
            self.assertTrue(res["ok"], res)

            # 5. add_signers (draft -> no approval needed)
            res = toolbox.call_tool(
                "add_signers",
                {
                    "request_id": "req_1",
                    "workflow_mode": "sequential",
                    "signers": [
                        {"name": "Alice", "email": "alice@example.com", "routing_order": 1},
                        {"name": "Bob", "email": "bob@example.com", "routing_order": 2},
                    ],
                },
            )
            self.assertTrue(res["ok"], res)

            # 6. send_signature_request -> delegates to server POST /approvals (no self-minted token!)
            gate = toolbox.call_tool("send_signature_request", {"request_id": "req_1"})
            self.assertFalse(gate["ok"])
            self.assertTrue(gate["confirmation_required"])
            self.assertIsNone(gate["confirmation_token"])
            self.assertEqual(gate["data"]["approval_id"], "apr_mock_1")

            res = toolbox.call_tool(
                "send_signature_request",
                {
                    "request_id": "req_1",
                    "confirmed": True,
                    "confirmation_token": "human_approved_token_1",
                },
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["data"]["status"], "sent")

            # Modifying active request signers requests server-side human approval!
            active_gate = toolbox.call_tool(
                "add_signers",
                {
                    "request_id": "req_1",
                    "workflow_mode": "parallel",
                    "signers": [{"name": "Carol", "email": "carol@example.com"}],
                },
            )
            self.assertFalse(active_gate["ok"])
            self.assertTrue(active_gate["confirmation_required"])

            # 7. get_signature_status (automatic retry on 503)
            self.state.fail_next_get_count = 1
            res = toolbox.call_tool("get_signature_status", {"request_id": "req_1"})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["data"]["status"], "sent")

            # 8. send_reminder (approval required)
            rem_gate = toolbox.call_tool("send_reminder", {"request_id": "req_1"})
            self.assertTrue(rem_gate["confirmation_required"])
            res = toolbox.call_tool(
                "send_reminder",
                {
                    "request_id": "req_1",
                    "confirmed": True,
                    "confirmation_token": "human_approved_token_2",
                },
            )
            self.assertTrue(res["ok"], res)

            # 9. cancel_signature_request (approval required)
            cancel_gate = toolbox.call_tool("cancel_signature_request", {"request_id": "req_1"})
            self.assertTrue(cancel_gate["confirmation_required"])
            res = toolbox.call_tool(
                "cancel_signature_request",
                {
                    "request_id": "req_1",
                    "reason": "Updated terms",
                    "confirmed": True,
                    "confirmation_token": "human_approved_token_3",
                },
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["data"]["status"], "canceled")

            # 10. download_signed_document
            out_doc = Path(tmp) / "signed.pdf"
            res = toolbox.call_tool(
                "download_signed_document",
                {"request_id": "req_1", "output_path": str(out_doc)},
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["data"]["integrity_verified"])
            self.assertTrue(out_doc.is_file())

            # 11. download_audit_certificate
            out_cert = Path(tmp) / "audit.pdf"
            res = toolbox.call_tool(
                "download_audit_certificate",
                {"request_id": "req_1", "output_path": str(out_cert)},
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["data"]["integrity_verified"])
            self.assertTrue(out_cert.is_file())

            # 12. create_template
            res = toolbox.call_tool(
                "create_template",
                {
                    "name": "Standard NDA",
                    "document_id": "doc_1",
                    "roles": ["employee_1", "employee_2"],
                    "fields": fields,
                },
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["data"]["template_id"], "tpl_1")

            # 13. list_documents
            res = toolbox.call_tool("list_documents", {"status": "sent"})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["data"]["total"], 1)

            mutating_calls = [r for r in self.state.requests_seen if r["method"] in {"POST", "PUT"}]
            self.assertGreaterEqual(len(mutating_calls), 7)
            for call in mutating_calls:
                self.assertEqual(call["auth"], "Bearer test-token")
                self.assertTrue(bool(call["idempotency_key"]), call)


if __name__ == "__main__":
    unittest.main()
