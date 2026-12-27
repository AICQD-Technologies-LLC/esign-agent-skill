/**
 * Zero-dependency TypeScript REST API client for Open E-Sign (Node 20+ / modern browsers).
 * Includes automatic retries with exponential backoff, jitter, and Idempotency-Key headers.
 */

import type {
  ESignClientOptions,
  AnalyzeDocumentResponse,
  CreateSignatureRequestInput,
  CreateTemplateInput,
  DocumentRecord,
  ListDocumentsResponse,
  SignatureField,
  SignatureRequestRecord,
  SignatureStatus,
  SignerInput,
  TemplateRecord,
  WorkflowMode,
} from "./types.ts";

export class ESignApiError extends Error {
  public readonly statusCode: number;
  public readonly retryable: boolean;
  public readonly details: unknown;

  constructor(message: string, statusCode: number, retryable: boolean, details?: unknown) {
    super(message);
    this.name = "ESignApiError";
    this.statusCode = statusCode;
    this.retryable = retryable;
    this.details = details;
  }
}

export class ESignClient {
  private readonly baseUrl: string;
  private readonly authMode: "bearer" | "api_key";
  private readonly apiKey?: string;
  private readonly apiKeyHeader: string;
  private readonly workspaceId?: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly backoffBaseMs: number;

  constructor(options: ESignClientOptions) {
    this.baseUrl = options.apiBaseUrl.replace(/\/+$/, "");
    this.authMode = options.authMode ?? "bearer";
    this.apiKey = options.apiKey;
    this.apiKeyHeader = options.apiKeyHeader ?? "X-API-Key";
    this.workspaceId = options.workspaceId;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxRetries = options.maxRetries ?? 3;
    this.backoffBaseMs = options.backoffBaseMs ?? 500;
  }

  private buildHeaders(idempotencyKey?: string, accept = "application/json"): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: accept,
      "User-Agent": "esign-agent-skill-ts/1.0.0",
    };
    if (this.apiKey) {
      if (this.authMode === "bearer") {
        headers.Authorization = `Bearer ${this.apiKey}`;
      } else {
        headers[this.apiKeyHeader] = this.apiKey;
      }
    }
    if (this.workspaceId) {
      headers["X-ESign-Workspace-Id"] = this.workspaceId;
    }
    if (idempotencyKey) {
      headers["Idempotency-Key"] = idempotencyKey;
    }
    return headers;
  }

  private async sleep(ms: number): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, ms));
  }

  private async requestJson<T>(
    method: string,
    path: string,
    body?: unknown,
    idempotencyKey?: string,
  ): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    const isMutating = ["POST", "PUT", "PATCH", "DELETE"].includes(method.toUpperCase());
    const idem = idempotencyKey ?? (isMutating ? crypto.randomUUID() : undefined);

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const headers = this.buildHeaders(idem);
        if (body !== undefined) {
          headers["Content-Type"] = "application/json";
        }
        const res = await fetch(url, {
          method,
          headers,
          body: body !== undefined ? JSON.stringify(body) : undefined,
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (res.ok) {
          return (await res.json()) as T;
        }
        const retryable = res.status === 429 || res.status >= 500;
        const details = await res.json().catch(() => undefined);
        const err = new ESignApiError(
          `Open E-Sign API returned HTTP ${res.status}`,
          res.status,
          retryable,
          details,
        );
        if (retryable && attempt < this.maxRetries) {
          const delay = this.backoffBaseMs * 2 ** attempt * (1 + Math.random() * 0.25);
          await this.sleep(Math.min(delay, 30_000));
          continue;
        }
        throw err;
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof ESignApiError) {
          throw err;
        }
        if (attempt < this.maxRetries) {
          const delay = this.backoffBaseMs * 2 ** attempt * (1 + Math.random() * 0.25);
          await this.sleep(Math.min(delay, 30_000));
          continue;
        }
        throw new ESignApiError(
          `Network error contacting Open E-Sign API: ${String(err)}`,
          0,
          true,
        );
      }
    }
    throw new ESignApiError("Exhausted retries contacting Open E-Sign API", 0, true);
  }

  private async requestBinary(path: string): Promise<{ bytes: Uint8Array; sha256?: string }> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method: "GET",
      headers: this.buildHeaders(undefined, "application/pdf"),
    });
    if (!res.ok) {
      throw new ESignApiError(`Download failed with HTTP ${res.status}`, res.status, res.status >= 500);
    }
    const buffer = await res.arrayBuffer();
    return {
      bytes: new Uint8Array(buffer),
      sha256: res.headers.get("X-Content-SHA256") ?? undefined,
    };
  }

  uploadDocumentFromUrl(
    sourceUrl: string,
    options?: {
      title?: string;
      storageProvider?: "url" | "s3" | "gcs" | "azure_blob";
      authHeaders?: Record<string, string>;
      metadata?: Record<string, unknown>;
      idempotencyKey?: string;
    },
  ): Promise<DocumentRecord> {
    return this.requestJson<DocumentRecord>(
      "POST",
      "/documents",
      {
        source_url: sourceUrl,
        storage_provider: options?.storageProvider ?? "url",
        title: options?.title,
        auth_headers: options?.authHeaders,
        metadata: options?.metadata,
      },
      options?.idempotencyKey,
    );
  }

  analyzeDocument(
    documentId: string,
    options?: { fieldTypes?: string[]; includeAcroform?: boolean; includeTextAnchors?: boolean; modelProvider?: string },
  ): Promise<AnalyzeDocumentResponse> {
    return this.requestJson<AnalyzeDocumentResponse>(
      "POST",
      `/documents/${encodeURIComponent(documentId)}/analyze`,
      {
        field_types: options?.fieldTypes,
        include_acroform: options?.includeAcroform ?? true,
        include_text_anchors: options?.includeTextAnchors ?? true,
        model_provider: options?.modelProvider,
      },
    );
  }

  configureSignatureFields(
    documentId: string,
    fields: SignatureField[],
    replaceExisting = true,
    idempotencyKey?: string,
  ): Promise<{ document_id: string; fields: SignatureField[] }> {
    return this.requestJson(
      "PUT",
      `/documents/${encodeURIComponent(documentId)}/fields`,
      { fields, replace_existing: replaceExisting },
      idempotencyKey,
    );
  }

  createSignatureRequest(
    input: CreateSignatureRequestInput,
    idempotencyKey?: string,
  ): Promise<SignatureRequestRecord> {
    return this.requestJson<SignatureRequestRecord>("POST", "/signature-requests", input, idempotencyKey);
  }

  addSigners(
    requestId: string,
    workflowMode: WorkflowMode,
    signers: SignerInput[],
    idempotencyKey?: string,
  ): Promise<SignatureRequestRecord> {
    return this.requestJson<SignatureRequestRecord>(
      "PUT",
      `/signature-requests/${encodeURIComponent(requestId)}/signers`,
      { workflow_mode: workflowMode, signers },
      idempotencyKey,
    );
  }

  sendSignatureRequest(
    requestId: string,
    options?: {
      emailSubject?: string;
      emailMessage?: string;
      personalizedMessages?: Record<string, string>;
      confirmationToken?: string;
      idempotencyKey?: string;
    },
  ): Promise<SignatureRequestRecord> {
    return this.requestJson<SignatureRequestRecord>(
      "POST",
      `/signature-requests/${encodeURIComponent(requestId)}/send`,
      {
        email_subject: options?.emailSubject,
        email_message: options?.emailMessage,
        personalized_messages: options?.personalizedMessages,
        confirmation_token: options?.confirmationToken,
      },
      options?.idempotencyKey,
    );
  }

  getSignatureStatus(requestId: string): Promise<SignatureRequestRecord> {
    return this.requestJson<SignatureRequestRecord>("GET", `/signature-requests/${encodeURIComponent(requestId)}`);
  }

  sendReminder(
    requestId: string,
    options?: { signerIds?: string[]; message?: string; onlyPending?: boolean; idempotencyKey?: string },
  ): Promise<{ request_id: string; reminded_signer_ids: string[]; sent_at: string }> {
    return this.requestJson(
      "POST",
      `/signature-requests/${encodeURIComponent(requestId)}/remind`,
      {
        signer_ids: options?.signerIds,
        message: options?.message,
        only_pending: options?.onlyPending ?? true,
      },
      options?.idempotencyKey,
    );
  }

  cancelSignatureRequest(
    requestId: string,
    options?: { reason?: string; notifySigners?: boolean; confirmationToken?: string; idempotencyKey?: string },
  ): Promise<SignatureRequestRecord> {
    return this.requestJson<SignatureRequestRecord>(
      "POST",
      `/signature-requests/${encodeURIComponent(requestId)}/cancel`,
      {
        reason: options?.reason,
        notify_signers: options?.notifySigners ?? true,
        confirmation_token: options?.confirmationToken,
      },
      options?.idempotencyKey,
    );
  }

  downloadSignedDocument(requestId: string): Promise<{ bytes: Uint8Array; sha256?: string }> {
    return this.requestBinary(`/signature-requests/${encodeURIComponent(requestId)}/document`);
  }

  downloadAuditCertificate(requestId: string): Promise<{ bytes: Uint8Array; sha256?: string }> {
    return this.requestBinary(`/signature-requests/${encodeURIComponent(requestId)}/audit-certificate`);
  }

  createTemplate(input: CreateTemplateInput, idempotencyKey?: string): Promise<TemplateRecord> {
    return this.requestJson<TemplateRecord>("POST", "/templates", input, idempotencyKey);
  }

  listDocuments(filters?: {
    status?: SignatureStatus;
    search?: string;
    signerEmail?: string;
    limit?: number;
    cursor?: string;
  }): Promise<ListDocumentsResponse> {
    const params = new URLSearchParams();
    if (filters?.status) params.set("status", filters.status);
    if (filters?.search) params.set("search", filters.search);
    if (filters?.signerEmail) params.set("signer_email", filters.signerEmail);
    if (filters?.limit) params.set("limit", String(filters.limit));
    if (filters?.cursor) params.set("cursor", filters.cursor);
    const qs = params.toString();
    return this.requestJson<ListDocumentsResponse>("GET", `/documents${qs ? `?${qs}` : ""}`);
  }
}
