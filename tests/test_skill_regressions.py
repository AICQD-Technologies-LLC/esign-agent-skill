"""Regression tests for Agent Skill Issues 15, 16, 17, 18, 19, 21.

Written BEFORE fixes to verify each bug reproduces on the current codebase.
"""

from __future__ import annotations

import importlib.resources as ilr
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from esign_skill import ESignClient, ESignConfig, ESignToolbox


class TestSkillRegressions(unittest.TestCase):
    # --- Issue 15: schemas/tools.json must live INSIDE the package and load via importlib.resources ---
    def test_issue_15_tools_json_packaged_inside_package(self) -> None:
        pkg_resource = ilr.files("esign_skill").joinpath("schemas/tools.json")
        self.assertTrue(pkg_resource.is_file(), "schemas/tools.json must be packaged inside esign_skill/schemas/")
        data = json.loads(pkg_resource.read_text(encoding="utf-8"))
        self.assertEqual(len(data["tools"]), 13)

    # --- Issue 16: Agent must NOT self-mint confirmation tokens; must delegate approval to server ---
    def test_issue_16_no_client_side_self_approval_token(self) -> None:
        cfg = ESignConfig(api_base_url="https://sign.example.com/api/v1", api_key="k")
        # Client config should not rely on a local confirmation_secret to self-approve sensitive actions
        self.assertFalse(hasattr(cfg, "confirmation_secret"), "Agent must not hold a local confirmation_secret to self-approve")

    # --- Issue 17: Local reads/writes require allowed_upload_dir, no overwrite by default, .pdf only ---
    def test_issue_17_local_file_access_and_download_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "sample.pdf"
            pdf.write_bytes(b"%PDF-1.7\nhello\n%%EOF")

            # Without allowed_upload_dir, local upload/analyze MUST be blocked
            tb_no_dir = ESignToolbox(ESignClient(ESignConfig(api_base_url="http://127.0.0.1:9/api/v1")))
            res_up = tb_no_dir.call_tool("upload_document", {"source": str(pdf)})
            self.assertFalse(res_up["ok"])
            self.assertEqual(res_up["error"]["error_code"], "SECURITY_VIOLATION")

            res_an = tb_no_dir.call_tool("analyze_document", {"local_path": str(pdf)})
            self.assertFalse(res_an["ok"])
            self.assertEqual(res_an["error"]["error_code"], "SECURITY_VIOLATION")

            # Non-.pdf output path and overwriting existing file without overwrite=True MUST be refused
            existing = Path(tmp) / "existing.pdf"
            existing.write_bytes(b"%PDF-1.7\nold\n%%EOF")
            bad_ext = Path(tmp) / "evil.exe"

            client = ESignClient(ESignConfig(api_base_url="http://127.0.0.1:9/api/v1", allowed_upload_dir=Path(tmp)))
            with self.assertRaises(Exception) as ctx1:
                client._finalize_pdf_download("req_1", b"%PDF-1.7\nnew", {}, str(bad_ext))
            self.assertIn("pdf", str(ctx1.exception).lower())

            with self.assertRaises(Exception) as ctx2:
                client._finalize_pdf_download("req_1", b"%PDF-1.7\nnew", {}, str(existing))
            self.assertIn("exists", str(ctx2.exception).lower())

    # --- Issue 18: URL upload downloads safely and sends multipart; s3/gs/az without fetcher errors clearly ---
    def test_issue_18_url_upload_multipart_and_cloud_uri_error(self) -> None:
        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == "/doc.pdf":
                    body = b"%PDF-1.7\nhello\n%%EOF"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/pdf")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/redirect-to-private":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:1/secret")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                seen["content_type"] = self.headers.get("Content-Type", "")
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                resp = json.dumps({"document_id": "doc_url_1", "title": "URL PDF", "sha256": "abc", "page_count": 1}).encode()
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            client = ESignClient(
                ESignConfig(api_base_url=f"http://127.0.0.1:{port}/api/v1", allow_private_urls=True)
            )
            res = client.upload_document(f"http://127.0.0.1:{port}/doc.pdf", title="URL PDF")
            self.assertEqual(res["document_id"], "doc_url_1")
            self.assertIn("multipart/form-data", seen.get("content_type", ""), "URL upload must send multipart/form-data to /documents!")

            # Cloud URI without cloud_fetcher must return a clear ValidationError instead of hitting API
            with self.assertRaises(Exception) as ctx:
                client.upload_document("s3://my-bucket/contract.pdf")
            self.assertIn("cloud_fetcher", str(ctx.exception).lower())
        finally:
            srv.shutdown()
            srv.server_close()

    # --- Issue 21: pyproject.toml uses pypdf (BSD) by default instead of AGPL pymupdf ---
    def test_issue_21_pdf_extra_uses_permissive_pypdf_by_default(self) -> None:
        pyproject = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
        # Under [project.optional-dependencies] pdf = [...], pymupdf must NOT be bundled into default pdf extra
        pdf_block = pyproject.split("pdf = [", 1)[1].split("]", 1)[0]
        self.assertIn("pypdf", pdf_block)
        self.assertNotIn("pymupdf", pdf_block, "AGPL pymupdf must not be in default pdf extra!")


if __name__ == "__main__":
    unittest.main()
