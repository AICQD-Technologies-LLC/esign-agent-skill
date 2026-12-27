"""End-to-end Python example for Open E-Sign Universal AI Agent Skill.

Demonstrates:
1. Loading configurable endpoint & credentials from environment variables
2. Uploading a local NDA PDF
3. Running deterministic field analysis (untrusted_content=True)
4. Creating a sequential 2-signer signature request with 3-day automatic reminders
5. Following the mandatory user confirmation token gate before sending
6. Checking status and downloading signed PDF + audit certificate once completed
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

from esign_skill import ESignClient, ESignConfig, ESignToolbox


def main() -> None:
    config = ESignConfig.from_env()
    # In production, set ESIGN_API_KEY and ESIGN_API_BASE_URL in your environment.
    client = ESignClient(config)
    toolbox = ESignToolbox(client)

    pdf_path = os.getenv("SAMPLE_NDA_PDF", "./sample_nda.pdf")

    # 1. Offline deterministic analysis before uploading
    analysis = toolbox.call_tool("analyze_document", {"local_path": pdf_path})
    print("Analysis result:", json.dumps(analysis, indent=2))
    if not analysis["ok"]:
        return

    # 2. Upload the document
    uploaded = toolbox.call_tool(
        "upload_document",
        {"source": pdf_path, "title": "Mutual NDA"},
    )
    if not uploaded["ok"]:
        print("Upload failed:", uploaded["error"])
        return
    document_id = uploaded["data"]["document_id"]

    # 3. Confirm/configure fields (user may adjust coordinates before calling this)
    suggested_fields = analysis["data"]["suggested_fields"]
    if suggested_fields:
        toolbox.call_tool(
            "configure_signature_fields",
            {"document_id": document_id, "fields": suggested_fields},
        )

    # 4. Create sequential 2-signer request with 3-day reminders & 14-day expiration
    expires_at = (datetime.now(timezone.utc) + timedelta(days=14)).isoformat()
    created = toolbox.call_tool(
        "create_signature_request",
        {
            "document_id": document_id,
            "title": "Employee Mutual NDA",
            "workflow_mode": "sequential",
            "signers": [
                {"name": "Alice Employee", "email": "alice@example.com", "role": "employee_1", "routing_order": 1},
                {"name": "Bob Manager", "email": "bob@example.com", "role": "employee_2", "routing_order": 2},
            ],
            "reminder_policy": {
                "enabled": True,
                "first_reminder_days": 3,
                "repeat_interval_days": 3,
                "max_reminders": 3,
            },
            "expires_at": expires_at,
        },
    )
    if not created["ok"]:
        print("Create failed:", created["error"])
        return
    request_id = created["data"]["request_id"]

    # 5. Attempt send — triggers mandatory confirmation gate first
    gate = toolbox.call_tool("send_signature_request", {"request_id": request_id})
    if gate.get("confirmation_required"):
        print("User confirmation required. Summary:", gate["data"]["summary"])
        token = gate["confirmation_token"]
        # Only after explicit human approval:
        sent = toolbox.call_tool(
            "send_signature_request",
            {
                "request_id": request_id,
                "email_subject": "Please sign: Mutual NDA",
                "confirmed": True,
                "confirmation_token": token,
            },
        )
        print("Send result:", json.dumps(sent, indent=2))

    # 6. Check status
    status = toolbox.call_tool("get_signature_status", {"request_id": request_id})
    print("Status:", json.dumps(status, indent=2))

    # 7. When completed, download signed PDF and audit certificate
    if status["ok"] and status["data"].get("status") == "completed":
        doc_dl = toolbox.call_tool(
            "download_signed_document",
            {"request_id": request_id, "output_path": "./signed_nda.pdf"},
        )
        cert_dl = toolbox.call_tool(
            "download_audit_certificate",
            {"request_id": request_id, "output_path": "./signed_nda_audit.pdf"},
        )
        print("Downloads:", json.dumps({"document": doc_dl, "certificate": cert_dl}, indent=2))


if __name__ == "__main__":
    main()
