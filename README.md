# Open E-Sign — Universal AI Agent Skill

A production-ready, platform-agnostic electronic signature management skill, REST client, OpenAPI 3.1.0 specification, and zero-dependency MCP server for **your organization**.

Works with **any** AI agent, orchestrator, or MCP host without depending on any proprietary AI provider or LLM SDK.

---

## Features

- **13 Standard Agent Tools**: `upload_document`, `analyze_document`, `configure_signature_fields`, `add_signers`, `create_signature_request`, `send_signature_request`, `get_signature_status`, `send_reminder`, `cancel_signature_request`, `download_signed_document`, `download_audit_certificate`, `create_template`, `list_documents`.
- **Multi-Source PDF Ingestion**: Local files, cloud storage URIs (`s3://`, `gs://`, `az://` via pluggable fetcher or API delegation), and authenticated HTTPS URLs with SSRF protection.
- **Deterministic + Pluggable Field Analysis**: Offline AcroForm and text-anchor detection using permissive BSD-3-Clause `pypdf` by default (optional `pdf-pymupdf` extra available separately — note PyMuPDF is licensed under AGPL-3.0 or a separate Artifex commercial license), plus `ModelAnalyzerProtocol` for interchangeable open or commercial models.
- **Sequential & Parallel Multi-Signer Routing**: Explicit `routing_order`, personalized signing invitation messages, automatic reminders, and expiration dates.
- **Security by Default**:
  - Action-bound HMAC confirmation tokens for sending, canceling, reminding, and modifying active requests.
  - Untrusted-content isolation (`untrusted_content: true`) and prompt-injection pattern detection on PDF text.
  - Anti-fabrication guard blocking signature image, consent, or audit-event injection.
  - Least-privilege RBAC scopes, read-only mode, path confinement, and SHA-256 download verification.
- **Resilience**: Exponential backoff retries with jitter on `429`/5xx/network errors and `Idempotency-Key` headers on all mutating calls.

---

## Installation

### Python Package & MCP Server

```bash
cd esign-agent
pip install -e ".[pdf,dev]"
```

Configure environment variables:

```bash
cp .env.example .env
# Edit .env with your ESIGN_API_BASE_URL and ESIGN_API_KEY
```

### Start the MCP Server (stdio)

```bash
python -m esign_skill.mcp_server
# or, if installed as a script:
esign-agent-mcp
```

Example MCP client configuration:

```json
{
  "mcpServers": {
    "esign-agent": {
      "command": "python",
      "args": ["-m", "esign_skill.mcp_server"],
      "env": {
        "ESIGN_API_BASE_URL": "https://sign.example.com/api/v1",
        "ESIGN_AUTH_MODE": "bearer",
        "ESIGN_API_KEY": "${ESIGN_API_KEY}"
      }
    }
  }
}
```

### TypeScript Client (Node 20+ / zero dependencies)

```bash
node --experimental-strip-types examples/typescript/quickstartWorkflow.ts
```

---

## Running Automated Tests

```bash
python -m unittest discover -s tests -v
```

---

## Project Layout

- `SKILL.md` — Portable skill manifest, rules, workflows, and tool reference.
- `openapi/esign-openapi.yaml` — OpenAPI 3.1.0 REST API specification.
- `schemas/tools.json` & `schemas/models.json` — Standardized JSON Schema definitions.
- `esign_skill/` — Python package (`config`, `errors`, `models`, `security`, `analyzer`, `client`, `tools`, `mcp_server`).
- `examples/python/` & `examples/typescript/` — Ready-to-use integration examples.
- `docs/ARCHITECTURE.md` — Modular architecture, status lifecycle, and extension guide.
- `docs/NATURAL_LANGUAGE_PLAYBOOKS.md` — Natural language command mappings.
- `tests/` — Comprehensive unit & protocol test suite.
