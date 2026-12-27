# Natural Language Playbooks

How any AI agent maps natural language instructions to standardized **Open E-Sign** tool calls.

---

## 1. "Send this NDA to two employees for signature."

1. `upload_document(source="<pdf_path_or_url>", title="NDA")`
2. `analyze_document(document_id="<doc_id>")`
3. Show candidate fields (flagging `untrusted_content: true`) and confirm positions with the user.
4. `configure_signature_fields(document_id="<doc_id>", fields=[...])`
5. `create_signature_request(document_id="<doc_id>", title="Employee NDA", workflow_mode="parallel", signers=[...])`
6. Ask for confirmation -> call `send_signature_request(request_id="<req_id>", confirmed=True, confirmation_token="<token>")`.

## 2. "Ask the first recipient to sign before sending it to the second recipient."

- Use `workflow_mode: "sequential"`.
- Assign `routing_order: 1` to the first signer and `routing_order: 2` to the second signer via `create_signature_request` or `add_signers`.
- If the request is already active, obtain confirmation before updating routing order.

## 3. "Remind everyone who has not signed after three days."

- **At creation time**: set `reminder_policy: {"enabled": true, "first_reminder_days": 3, "repeat_interval_days": 3, "max_reminders": 3}` in `create_signature_request`.
- **On demand**: call `get_signature_status(request_id)` to verify pending recipients, then request user confirmation and invoke `send_reminder(request_id, only_pending=True, confirmed=True, confirmation_token="<token>")`.

## 4. "Show me all outstanding signature requests."

- Call `list_documents` for active statuses:
  - `list_documents(status="sent")`
  - `list_documents(status="viewed")`
  - `list_documents(status="partially_signed")`
- Summarize title, status, pending signers, and expiration dates.

## 5. "Download the completed agreement and its audit certificate."

1. `get_signature_status(request_id="<req_id>")` — verify `status == "completed"`.
2. `download_signed_document(request_id="<req_id>", output_path="./signed_agreement.pdf")`
3. `download_audit_certificate(request_id="<req_id>", output_path="./audit_certificate.pdf")`
4. Report saved paths and verified SHA-256 digests.
