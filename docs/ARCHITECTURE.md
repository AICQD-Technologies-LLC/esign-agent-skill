# Open E-Sign Skill — Architecture & Extension Guide

## 1. Layered Modular Design

```text
+-------------------------------------------------------------------+
|  Any AI Agent / Orchestrator / MCP Host / Custom Web Backend      |
|  (No proprietary LLM or vendor SDK required)                      |
+---------------------------------+---------------------------------+
                                  | JSON-RPC 2.0 (stdio) or Python API
+---------------------------------v---------------------------------+
|  MCP Server (esign_skill/mcp_server.py)                            |
|  - initialize, ping, tools/list, tools/call                       |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|  Toolbox Layer (esign_skill/tools.py)                              |
|  - 13 standard tools + JSON/Pydantic validation                   |
|  - Anti-fabrication guard (rejects fake signatures/consent)       |
|  - RBAC scope enforcement & read-only mode                        |
|  - HMAC confirmation token gate for sensitive actions             |
+----------------+----------------------------------+---------------+
                 |                                  |
+----------------v----------------+ +---------------v---------------+
| Document Analyzer               | | REST API Client               |
| (esign_skill/analyzer.py)        | | (esign_skill/client.py)        |
| - Deterministic AcroForm/regex  | | - Local/Cloud/HTTPS ingestion |
| - Untrusted-content tagging     | | - SSRF & path guards          |
| - Prompt-injection detection    | | - Retries + backoff + jitter  |
| - Pluggable ModelAnalyzerProto  | | - Idempotency-Key + SHA-256   |
+---------------------------------+ +---------------+---------------+
                                                    | HTTPS REST
+---------------------------------------------------v---------------+
|  Open E-Sign Web Application API (OpenAPI 3.1.0)                   |
|  https://sign.example.com/api/v1                                    |
+-------------------------------------------------------------------+
```

## 2. Document Status Lifecycle

Valid statuses tracked by `get_signature_status` and `list_documents`:

```text
draft -> sent -> viewed -> partially_signed -> completed
  |        |        |              |
  +--------+--------+--------------+---> canceled
           |        |              |
           +--------+--------------+---> declined
           |        |              |
           +--------+--------------+---> expired
```

Active statuses requiring explicit user confirmation before modification or cancellation:
- `sent`
- `viewed`
- `partially_signed`

## 3. Security Model

| Threat | Control |
|---|---|
| Prompt injection inside PDF text or AcroForm labels | `untrusted_content: true` envelope, control-char sanitization, length caps, pattern warnings (`security.py`) |
| Unauthorized send/cancel/remind/modify | Action- and resource-bound HMAC-SHA256 `confirmation_token` (`ConfirmationRequiredError` HTTP 428 semantic) |
| Forged signatures or consent | `reject_fabrication_fields` recursively blocks forbidden keys (`signature_image`, `signer_consent`, `audit_event`, etc.) |
| SSRF via malicious PDF URLs | `validate_remote_url` blocks non-HTTPS (unless dev flag set), localhost, metadata endpoints, and private/link-local IPs |
| Local path traversal | `validate_local_path` resolves symlinks and confines reads/writes to `ESIGN_ALLOWED_UPLOAD_DIR` when configured |
| Tampered downloads | SHA-256 digest computed on every download and verified against `X-Content-SHA256` |
| Over-privileged agents | Per-tool scope check (`documents:read/write`, `requests:read/write/send/cancel`, `templates:write`, `audit:read`) + `read_only` mode |
| Duplicate side effects on retry | Automatic UUID `Idempotency-Key` on all mutating HTTP requests |

## 4. Plugging In an Interchangeable AI Model for Field Detection

Implement `ModelAnalyzerProtocol` without changing core code:

```python
from esign_skill.analyzer import DocumentAnalyzer, ModelAnalyzerProtocol
from esign_skill.models import FieldType, SignatureField

class CustomLocalVisionAnalyzer:
    provider_name = "local_vision_v1"

    def suggest_fields(self, pdf_bytes, *, page_count, field_types=None):
        # Call Ollama, vLLM, ONNX, or any HTTP endpoint
        return [
            SignatureField(
                field_id="model_1",
                field_type=FieldType.SIGNATURE,
                page=1,
                x=100,
                y=600,
                width=180,
                height=36,
                confidence=0.91,
                source="model",
            )
        ]

analyzer = DocumentAnalyzer()
analyzer.register_adapter(CustomLocalVisionAnalyzer())
```

## 5. Plugging In Cloud Storage Fetchers (S3 / GCS / Azure Blob)

Pass a custom `cloud_fetcher(uri, auth_headers) -> (filename, pdf_bytes)` to `ESignClient` if you prefer client-side streaming instead of delegating `source_url` fetching to the Open E-Sign server.
