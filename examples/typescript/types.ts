/**
 * Shared TypeScript types matching Open E-Sign OpenAPI 3.1.0 specification.
 */

export type SignatureStatus =
  | "draft"
  | "sent"
  | "viewed"
  | "partially_signed"
  | "completed"
  | "declined"
  | "expired"
  | "canceled";

export type WorkflowMode = "sequential" | "parallel";

export type FieldType = "signature" | "initials" | "name" | "date" | "text";

export interface SignatureField {
  field_id: string;
  field_type: FieldType;
  page: number;
  x: number;
  y: number;
  width: number;
  height: number;
  signer_role?: string;
  signer_id?: string;
  label?: string;
  required?: boolean;
  confidence?: number;
  source?: "acroform" | "text_anchor" | "heuristic" | "model" | "user";
}

export interface SignerInput {
  signer_id?: string;
  name: string;
  email: string;
  role?: string;
  routing_order?: number;
  message?: string;
}

export interface SignerStatus extends SignerInput {
  status: "pending" | "invited" | "viewed" | "signed" | "declined";
  viewed_at?: string | null;
  signed_at?: string | null;
  signing_link_sent_at?: string | null;
}

export interface ReminderPolicy {
  enabled?: boolean;
  first_reminder_days?: number;
  repeat_interval_days?: number;
  max_reminders?: number;
}

export interface DocumentRecord {
  document_id: string;
  title: string;
  filename?: string;
  sha256: string;
  page_count: number;
  file_size_bytes?: number;
  storage_provider?: string;
  created_at: string;
  metadata?: Record<string, unknown>;
}

export interface AnalyzeDocumentResponse {
  document_id: string;
  page_count: number;
  analyzer_used?: string;
  untrusted_content: true;
  security_warnings?: string[];
  suggested_fields: SignatureField[];
}

export interface SignatureRequestRecord {
  request_id: string;
  document_id?: string;
  template_id?: string | null;
  title: string;
  status: SignatureStatus;
  workflow_mode: WorkflowMode;
  signers: SignerStatus[];
  fields?: SignatureField[];
  reminder_policy?: ReminderPolicy;
  expires_at?: string | null;
  created_at: string;
  updated_at?: string;
  completed_at?: string | null;
  signed_document_sha256?: string | null;
  audit_certificate_sha256?: string | null;
}

export interface CreateSignatureRequestInput {
  document_id?: string;
  template_id?: string;
  title: string;
  workflow_mode?: WorkflowMode;
  signers?: SignerInput[];
  fields?: SignatureField[];
  email_subject?: string;
  email_message?: string;
  reminder_policy?: ReminderPolicy;
  expires_at?: string;
  metadata?: Record<string, unknown>;
}

export interface CreateTemplateInput {
  name: string;
  description?: string;
  document_id: string;
  default_workflow_mode?: WorkflowMode;
  roles: string[];
  fields: SignatureField[];
  default_reminder_policy?: ReminderPolicy;
  default_expiration_days?: number;
}

export interface TemplateRecord extends CreateTemplateInput {
  template_id: string;
  created_at: string;
}

export interface ListDocumentsResponse {
  items: SignatureRequestRecord[];
  total: number;
  next_cursor?: string | null;
}

export interface ESignClientOptions {
  apiBaseUrl: string;
  authMode?: "bearer" | "api_key";
  apiKey?: string;
  apiKeyHeader?: string;
  workspaceId?: string;
  timeoutMs?: number;
  maxRetries?: number;
  backoffBaseMs?: number;
}
