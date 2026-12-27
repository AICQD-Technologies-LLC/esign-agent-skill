"""Unified 13-tool dispatcher for Open E-Sign with packaged schemas (importlib.resources),
strict file confinement, and server-enforced human approval gates (no agent self-approval).
"""

from __future__ import annotations

import importlib.resources as ilr
import json
from typing import Any, Dict, List, Optional

from pydantic import ValidationError as PydanticValidationError

from .analyzer import DocumentAnalyzer
from .client import ESignClient
from .errors import ESignError, ConfirmationRequiredError, ValidationError
from .models import (
    ACTIVE_STATUSES,
    FieldType,
    ReminderPolicy,
    SignatureField,
    SignerInput,
    ToolResponse,
    WorkflowMode,
)
from .security import (
    check_scope,
    reject_fabrication_fields,
    validate_local_path,
)


def _load_tool_definitions() -> List[Dict[str, Any]]:
    """Load packaged tools.json via importlib.resources; fail loudly if missing."""
    resource = ilr.files("esign_skill").joinpath("schemas/tools.json")
    if not resource.is_file():
        raise FileNotFoundError(
            "Required packaged schema 'esign_skill/schemas/tools.json' is missing. "
            "Verify package-data installation."
        )
    raw = json.loads(resource.read_text(encoding="utf-8"))
    tools = list(raw.get("tools", []))
    if not tools:
        raise RuntimeError("Packaged schemas/tools.json contains 0 tool definitions.")
    return tools


TOOL_DEFINITIONS: List[Dict[str, Any]] = _load_tool_definitions()

TOOL_METADATA: Dict[str, Dict[str, Any]] = {
    "upload_document": {"scope": "documents:write", "mutating": True},
    "analyze_document": {"scope": "documents:read", "mutating": False},
    "configure_signature_fields": {"scope": "documents:write", "mutating": True},
    "add_signers": {"scope": "requests:write", "mutating": True},
    "create_signature_request": {"scope": "requests:write", "mutating": True},
    "send_signature_request": {"scope": "requests:send", "mutating": True},
    "get_signature_status": {"scope": "requests:read", "mutating": False},
    "send_reminder": {"scope": "requests:send", "mutating": True},
    "cancel_signature_request": {"scope": "requests:cancel", "mutating": True},
    "download_signed_document": {"scope": "documents:read", "mutating": False},
    "download_audit_certificate": {"scope": "audit:read", "mutating": False},
    "create_template": {"scope": "templates:write", "mutating": True},
    "list_documents": {"scope": "requests:read", "mutating": False},
}


class ESignToolbox:
    """Platform-agnostic tool execution layer exposing all 13 standard Open E-Sign tools."""

    def __init__(
        self,
        client: Optional[ESignClient] = None,
        *,
        analyzer: Optional[DocumentAnalyzer] = None,
    ) -> None:
        self.client = client or ESignClient()
        self.analyzer = analyzer or DocumentAnalyzer()

    @staticmethod
    def list_tools() -> List[Dict[str, Any]]:
        """Return MCP-compatible tool definitions (name, description, inputSchema)."""
        return [
            {
                "name": t["name"],
                "description": t["description"],
                "inputSchema": t["inputSchema"],
            }
            for t in TOOL_DEFINITIONS
        ]

    def _request_human_approval(
        self,
        *,
        tool_name: str,
        action: str,
        resource_id: str,
        payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Request a server-side pending approval that ONLY a signed-in human can approve."""
        approval = self.client.create_approval_request(
            action=action,
            request_id=resource_id,
            payload=payload,
        )
        return ToolResponse(
            ok=False,
            tool=tool_name,
            data={
                "approval_id": approval.get("approval_id"),
                "approval_url": approval.get("approval_url"),
                "content_hash": approval.get("content_hash"),
                "expires_at": approval.get("expires_at"),
                "summary": approval.get("summary", {}),
            },
            error={
                "error_code": "APPROVAL_REQUIRED",
                "message": (
                    f"Human approval in the web app is required before executing {action!r}. "
                    "Show the live summary (recipients, order, document SHA-256, message, expiration, reminders) "
                    "and approval_url to the user, then re-invoke with confirmed=true and the human-issued confirmation_token."
                ),
                "retryable": False,
            },
            confirmation_required=True,
        ).model_dump()

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Dispatch a tool call with full security, scope, human-approval, and error handling."""
        args = dict(arguments or {})
        if name not in TOOL_METADATA:
            return ToolResponse(
                ok=False,
                tool=name,
                error={
                    "error_code": "UNKNOWN_TOOL",
                    "message": f"Unknown tool: {name!r}. Available: {sorted(TOOL_METADATA.keys())}",
                    "retryable": False,
                },
            ).model_dump()

        meta = TOOL_METADATA[name]
        try:
            reject_fabrication_fields(args)
            check_scope(
                required_scope=meta["scope"],
                granted_scopes=self.client.config.scopes,
                read_only=self.client.config.read_only,
                mutating=meta["mutating"],
                tool_name=name,
            )
            handler = getattr(self, f"_tool_{name}")
            return handler(args)

        except ConfirmationRequiredError as exc:
            return ToolResponse(
                ok=False,
                tool=name,
                data={"summary": exc.summary},
                error=exc.to_dict(),
                confirmation_required=True,
            ).model_dump()
        except PydanticValidationError as exc:
            return ToolResponse(
                ok=False,
                tool=name,
                error={
                    "error_code": "VALIDATION_ERROR",
                    "message": f"Invalid arguments for {name!r}.",
                    "retryable": False,
                    "details": {"errors": exc.errors()},
                },
            ).model_dump()
        except ESignError as exc:
            return ToolResponse(
                ok=False,
                tool=name,
                error=exc.to_dict(),
            ).model_dump()
        except Exception as exc:  # pragma: no cover
            return ToolResponse(
                ok=False,
                tool=name,
                error={
                    "error_code": "INTERNAL_ERROR",
                    "message": str(exc),
                    "retryable": False,
                },
            ).model_dump()

    # --- Tool Implementations ---

    def _tool_upload_document(self, args: Dict[str, Any]) -> Dict[str, Any]:
        source = str(args.get("source", "")).strip()
        if not source:
            raise ValidationError("'source' is required.")
        data = self.client.upload_document(
            source,
            source_type=args.get("source_type", "auto"),
            title=args.get("title"),
            auth_headers=args.get("auth_headers"),
            metadata=args.get("metadata"),
            idempotency_key=args.get("idempotency_key"),
        )
        return ToolResponse(ok=True, tool="upload_document", data=data).model_dump()

    def _tool_analyze_document(self, args: Dict[str, Any]) -> Dict[str, Any]:
        local_path = args.get("local_path")
        document_id = args.get("document_id")
        field_types_raw = args.get("field_types")
        include_acroform = bool(args.get("include_acroform", True))
        include_text_anchors = bool(args.get("include_text_anchors", True))
        model_provider = args.get("model_provider")

        if local_path:
            resolved = validate_local_path(
                local_path,
                allowed_dir=self.client.config.allowed_upload_dir,
                must_exist=True,
            )
            ftypes = [FieldType(t) for t in field_types_raw] if field_types_raw else None
            analysis = self.analyzer.analyze_bytes(
                resolved.read_bytes(),
                document_id=document_id,
                field_types=ftypes,
                include_acroform=include_acroform,
                include_text_anchors=include_text_anchors,
                model_provider=model_provider,
            )
            return ToolResponse(
                ok=True,
                tool="analyze_document",
                data=analysis.model_dump(),
                untrusted_content=True,
                warnings=analysis.security_warnings,
            ).model_dump()

        if not document_id:
            raise ValidationError("Either 'document_id' or 'local_path' is required.")
        data = self.client.analyze_document(
            str(document_id),
            field_types=field_types_raw,
            include_acroform=include_acroform,
            include_text_anchors=include_text_anchors,
            model_provider=model_provider,
        )
        data["untrusted_content"] = True
        warnings = list(data.get("security_warnings") or [])
        return ToolResponse(
            ok=True,
            tool="analyze_document",
            data=data,
            untrusted_content=True,
            warnings=warnings,
        ).model_dump()

    def _tool_configure_signature_fields(self, args: Dict[str, Any]) -> Dict[str, Any]:
        document_id = str(args.get("document_id", "")).strip()
        if not document_id:
            raise ValidationError("'document_id' is required.")
        raw_fields = args.get("fields")
        if not isinstance(raw_fields, list) or not raw_fields:
            raise ValidationError("'fields' must be a non-empty list.")
        validated_fields = [SignatureField.model_validate(f).model_dump(exclude_none=True) for f in raw_fields]
        replace_existing = bool(args.get("replace_existing", True))
        token = args.get("confirmation_token") if bool(args.get("confirmed", False)) else None

        # Server decides whether any active request exists for this document (never trusts client flag).
        try:
            data = self.client.configure_signature_fields(
                document_id,
                validated_fields,
                replace_existing=replace_existing,
                confirmation_token=token,
                idempotency_key=args.get("idempotency_key"),
            )
        except ConfirmationRequiredError:
            return self._request_human_approval(
                tool_name="configure_signature_fields",
                action="configure_signature_fields",
                resource_id=document_id,
                payload={"fields": validated_fields, "replace_existing": replace_existing},
            )
        return ToolResponse(ok=True, tool="configure_signature_fields", data=data).model_dump()

    def _tool_add_signers(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(args.get("request_id", "")).strip()
        if not request_id:
            raise ValidationError("'request_id' is required.")
        workflow_mode = WorkflowMode(args.get("workflow_mode", "sequential")).value
        raw_signers = args.get("signers")
        if not isinstance(raw_signers, list) or not raw_signers:
            raise ValidationError("'signers' must be a non-empty list.")
        validated_signers = [SignerInput.model_validate(s).model_dump(exclude_none=True) for s in raw_signers]

        status_data = self.client.get_signature_status(request_id)
        token = args.get("confirmation_token") if bool(args.get("confirmed", False)) else None
        if status_data.get("status") in ACTIVE_STATUSES and not token:
            return self._request_human_approval(
                tool_name="add_signers",
                action="add_signers",
                resource_id=request_id,
                payload={"workflow_mode": workflow_mode, "signers": validated_signers},
            )

        data = self.client.add_signers(
            request_id,
            workflow_mode=workflow_mode,
            signers=validated_signers,
            confirmation_token=token,
            idempotency_key=args.get("idempotency_key"),
        )
        return ToolResponse(ok=True, tool="add_signers", data=data).model_dump()

    def _tool_create_signature_request(self, args: Dict[str, Any]) -> Dict[str, Any]:
        title = str(args.get("title", "")).strip()
        if not title:
            raise ValidationError("'title' is required.")
        workflow_mode = WorkflowMode(args.get("workflow_mode", "sequential")).value
        signers = (
            [SignerInput.model_validate(s).model_dump(exclude_none=True) for s in args["signers"]]
            if args.get("signers") is not None
            else None
        )
        fields = (
            [SignatureField.model_validate(f).model_dump(exclude_none=True) for f in args["fields"]]
            if args.get("fields") is not None
            else None
        )
        reminder_policy = (
            ReminderPolicy.model_validate(args["reminder_policy"]).model_dump()
            if args.get("reminder_policy") is not None
            else None
        )
        data = self.client.create_signature_request(
            title,
            document_id=args.get("document_id"),
            template_id=args.get("template_id"),
            workflow_mode=workflow_mode,
            signers=signers,
            fields=fields,
            email_subject=args.get("email_subject"),
            email_message=args.get("email_message"),
            reminder_policy=reminder_policy,
            expires_at=args.get("expires_at"),
            metadata=args.get("metadata"),
            idempotency_key=args.get("idempotency_key"),
        )
        return ToolResponse(ok=True, tool="create_signature_request", data=data).model_dump()

    def _tool_send_signature_request(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(args.get("request_id", "")).strip()
        if not request_id:
            raise ValidationError("'request_id' is required.")
        payload = {
            k: v
            for k, v in {
                "email_subject": args.get("email_subject"),
                "email_message": args.get("email_message"),
                "personalized_messages": args.get("personalized_messages"),
            }.items()
            if v is not None
        }
        token = args.get("confirmation_token") if bool(args.get("confirmed", False)) else None
        if not token:
            return self._request_human_approval(
                tool_name="send_signature_request",
                action="send_signature_request",
                resource_id=request_id,
                payload=payload,
            )
        data = self.client.send_signature_request(
            request_id,
            email_subject=args.get("email_subject"),
            email_message=args.get("email_message"),
            personalized_messages=args.get("personalized_messages"),
            confirmation_token=token,
            idempotency_key=args.get("idempotency_key"),
        )
        failures = list(data.get("delivery_failures") or [])
        if not failures and isinstance(data.get("email_deliveries"), list):
            failures = [d for d in data["email_deliveries"] if d.get("status") != "sent"]
        warnings = [
            f"Email delivery failed for {d.get('email', 'unknown')}: {d.get('error_message') or 'delivery error'}. Use send_reminder to resend."
            for d in failures
        ]
        return ToolResponse(ok=True, tool="send_signature_request", data=data, warnings=warnings).model_dump()

    def _tool_get_signature_status(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(args.get("request_id", "")).strip()
        if not request_id:
            raise ValidationError("'request_id' is required.")
        data = self.client.get_signature_status(request_id)
        return ToolResponse(ok=True, tool="get_signature_status", data=data).model_dump()

    def _tool_send_reminder(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(args.get("request_id", "")).strip()
        if not request_id:
            raise ValidationError("'request_id' is required.")
        payload = {
            k: v
            for k, v in {
                "signer_ids": args.get("signer_ids"),
                "message": args.get("message"),
                "only_pending": bool(args.get("only_pending", True)),
            }.items()
            if v is not None
        }
        token = args.get("confirmation_token") if bool(args.get("confirmed", False)) else None
        if not token:
            return self._request_human_approval(
                tool_name="send_reminder",
                action="send_reminder",
                resource_id=request_id,
                payload=payload,
            )
        data = self.client.send_reminder(
            request_id,
            signer_ids=args.get("signer_ids"),
            message=args.get("message"),
            only_pending=bool(args.get("only_pending", True)),
            confirmation_token=token,
            idempotency_key=args.get("idempotency_key"),
        )
        failures = list(data.get("delivery_failures") or [])
        if not failures and isinstance(data.get("email_deliveries"), list):
            failures = [d for d in data["email_deliveries"] if d.get("status") != "sent"]
        warnings = [
            f"Reminder email delivery failed for {d.get('email', 'unknown')}: {d.get('error_message') or 'delivery error'}. Retry send_reminder to resend."
            for d in failures
        ]
        return ToolResponse(ok=True, tool="send_reminder", data=data, warnings=warnings).model_dump()

    def _tool_cancel_signature_request(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(args.get("request_id", "")).strip()
        if not request_id:
            raise ValidationError("'request_id' is required.")
        payload = {
            k: v
            for k, v in {
                "reason": args.get("reason"),
                "notify_signers": bool(args.get("notify_signers", True)),
            }.items()
            if v is not None
        }
        token = args.get("confirmation_token") if bool(args.get("confirmed", False)) else None
        if not token:
            return self._request_human_approval(
                tool_name="cancel_signature_request",
                action="cancel_signature_request",
                resource_id=request_id,
                payload=payload,
            )
        data = self.client.cancel_signature_request(
            request_id,
            reason=args.get("reason"),
            notify_signers=bool(args.get("notify_signers", True)),
            confirmation_token=token,
            idempotency_key=args.get("idempotency_key"),
        )
        return ToolResponse(ok=True, tool="cancel_signature_request", data=data).model_dump()

    def _tool_download_signed_document(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(args.get("request_id", "")).strip()
        if not request_id:
            raise ValidationError("'request_id' is required.")
        data = self.client.download_signed_document(
            request_id,
            output_path=args.get("output_path"),
            overwrite=bool(args.get("overwrite", False)),
        )
        return ToolResponse(ok=True, tool="download_signed_document", data=data).model_dump()

    def _tool_download_audit_certificate(self, args: Dict[str, Any]) -> Dict[str, Any]:
        request_id = str(args.get("request_id", "")).strip()
        if not request_id:
            raise ValidationError("'request_id' is required.")
        data = self.client.download_audit_certificate(
            request_id,
            output_path=args.get("output_path"),
            overwrite=bool(args.get("overwrite", False)),
        )
        return ToolResponse(ok=True, tool="download_audit_certificate", data=data).model_dump()

    def _tool_create_template(self, args: Dict[str, Any]) -> Dict[str, Any]:
        name = str(args.get("name", "")).strip()
        document_id = str(args.get("document_id", "")).strip()
        roles = args.get("roles")
        raw_fields = args.get("fields")
        if not name or not document_id or not roles or not raw_fields:
            raise ValidationError("'name', 'document_id', 'roles', and 'fields' are all required.")
        validated_fields = [SignatureField.model_validate(f).model_dump(exclude_none=True) for f in raw_fields]
        reminder_policy = (
            ReminderPolicy.model_validate(args["default_reminder_policy"]).model_dump()
            if args.get("default_reminder_policy") is not None
            else None
        )
        data = self.client.create_template(
            name=name,
            document_id=document_id,
            roles=list(roles),
            fields=validated_fields,
            description=args.get("description"),
            default_workflow_mode=WorkflowMode(args.get("default_workflow_mode", "sequential")).value,
            default_reminder_policy=reminder_policy,
            default_expiration_days=int(args.get("default_expiration_days", 14)),
            idempotency_key=args.get("idempotency_key"),
        )
        return ToolResponse(ok=True, tool="create_template", data=data).model_dump()

    def _tool_list_documents(self, args: Dict[str, Any]) -> Dict[str, Any]:
        data = self.client.list_documents(
            status=args.get("status"),
            search=args.get("search"),
            signer_email=args.get("signer_email"),
            limit=int(args.get("limit", 25)),
            cursor=args.get("cursor"),
        )
        return ToolResponse(ok=True, tool="list_documents", data=data).model_dump()
