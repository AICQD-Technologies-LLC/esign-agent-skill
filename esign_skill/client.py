"""Production REST API client for Open E-Sign with retries, backoff, idempotency,
safe URL multipart ingestion, and server-side human approval helpers.
"""

from __future__ import annotations

import json
import random
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests

from .config import ESignConfig
from .errors import (
    ESignError,
    AuthenticationError,
    ConfirmationRequiredError,
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    ServerError,
    TransportError,
    ValidationError,
)
from .security import (
    compute_sha256_hex,
    download_remote_pdf_safely,
    validate_local_path,
    validate_pdf_bytes,
)

CloudFetcher = Callable[[str, Optional[Dict[str, str]]], Tuple[str, bytes]]


class ESignClient:
    """HTTP client for the Open E-Sign Web Application REST API."""

    def __init__(
        self,
        config: Optional[ESignConfig] = None,
        *,
        session: Optional[requests.Session] = None,
        cloud_fetcher: Optional[CloudFetcher] = None,
    ) -> None:
        self.config = config or ESignConfig.from_env()
        self.session = session or requests.Session()
        self.cloud_fetcher = cloud_fetcher

    def _build_headers(
        self,
        *,
        idempotency_key: Optional[str] = None,
        extra: Optional[Dict[str, str]] = None,
    ) -> Dict[str, str]:
        headers = self.config.build_auth_headers()
        headers.setdefault("Accept", "application/json")
        headers["User-Agent"] = "esign-agent-skill/1.1.0"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if extra:
            headers.update(extra)
        return headers

    def _map_http_error(self, response: requests.Response) -> ESignError:
        status = response.status_code
        message = f"Open E-Sign API returned HTTP {status}"
        details: Dict[str, Any] = {}
        try:
            body = response.json()
            if isinstance(body, dict):
                detail_obj = body.get("detail")
                if isinstance(detail_obj, dict):
                    message = str(detail_obj.get("message") or message)
                    details = detail_obj
                else:
                    message = str(body.get("message") or detail_obj or message)
                    details = body
        except ValueError:
            if response.text:
                details = {"body_preview": response.text[:300]}

        if status == 400:
            return ValidationError(message, details=details)
        if status == 401:
            return AuthenticationError(message, status_code=401, details=details)
        if status == 403:
            return PermissionDeniedError(message, details=details)
        if status == 404:
            return NotFoundError(message, details=details)
        if status == 409:
            return ConflictError(message, details=details)
        if status == 428:
            return ConfirmationRequiredError(
                message,
                action=str(details.get("action") or "sensitive_action"),
                resource_id=str(details.get("resource_id") or ""),
                confirmation_token="",
                summary=details.get("summary") if isinstance(details.get("summary"), dict) else details,
            )
        if status == 429:
            retry_after_raw = response.headers.get("Retry-After")
            retry_after = float(retry_after_raw) if retry_after_raw and retry_after_raw.isdigit() else None
            return RateLimitError(message, retry_after_seconds=retry_after, details=details)
        if status >= 500:
            return ServerError(message, status_code=status, details=details)
        return ESignError(message, status_code=status, retryable=False, details=details)

    def _sleep_backoff(self, attempt: int, retry_after: Optional[float] = None) -> None:
        if retry_after is not None:
            delay = min(retry_after, 30.0)
        else:
            base = self.config.backoff_base_seconds * (2 ** attempt)
            jitter = random.uniform(0.0, 0.25 * base)
            delay = min(base + jitter, 30.0)
        time.sleep(delay)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        files: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        expect_bytes: bool = False,
    ) -> Any:
        url = f"{self.config.api_base_url}{path}"
        is_mutating = method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
        idem_key = idempotency_key or (str(uuid.uuid4()) if is_mutating else None)
        headers = self._build_headers(
            idempotency_key=idem_key,
            extra={"Accept": "application/pdf"} if expect_bytes else None,
        )

        last_exc: Optional[ESignError] = None
        for attempt in range(self.config.max_retries + 1):
            try:
                response = self.session.request(
                    method=method.upper(),
                    url=url,
                    params=params,
                    json=json_body,
                    data=data,
                    files=files,
                    headers=headers,
                    timeout=self.config.timeout_seconds,
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                last_exc = TransportError(
                    f"Network error contacting Open E-Sign API: {exc}",
                    details={"method": method, "path": path, "attempt": attempt + 1},
                )
                if attempt < self.config.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise last_exc from exc

            if 200 <= response.status_code < 300:
                if expect_bytes:
                    return response.content, response.headers
                if not response.content:
                    return {}
                return response.json()

            err = self._map_http_error(response)
            last_exc = err
            if err.retryable and attempt < self.config.max_retries:
                retry_after = err.details.get("retry_after_seconds") if isinstance(err.details, dict) else None
                self._sleep_backoff(attempt, retry_after=retry_after)
                continue
            raise err

        assert last_exc is not None
        raise last_exc

    # --- Source Ingestion (Issue 17 & 18) ---

    def _detect_source_type(self, source: str, source_type: str = "auto") -> str:
        if source_type != "auto":
            return source_type
        lowered = source.lower()
        if lowered.startswith("s3://"):
            return "s3"
        if lowered.startswith("gs://"):
            return "gcs"
        if lowered.startswith("az://") or (lowered.startswith("https://") and ".blob.core.windows.net" in lowered):
            return "azure_blob"
        if lowered.startswith(("https://", "http://")):
            return "url"
        return "local"

    def _upload_pdf_multipart(
        self,
        filename: str,
        pdf_bytes: bytes,
        *,
        title: Optional[str],
        metadata: Optional[Dict[str, Any]],
        idempotency_key: Optional[str],
    ) -> Dict[str, Any]:
        max_bytes = self.config.max_upload_mb * 1024 * 1024
        validate_pdf_bytes(pdf_bytes, max_bytes=max_bytes)
        form_data: Dict[str, Any] = {"title": title or Path(filename).stem}
        if metadata:
            form_data["metadata"] = json.dumps(metadata)
        return self._request(
            "POST",
            "/documents",
            data=form_data,
            files={"file": (filename, pdf_bytes, "application/pdf")},
            idempotency_key=idempotency_key,
        )

    def upload_document(
        self,
        source: str,
        *,
        source_type: str = "auto",
        title: Optional[str] = None,
        auth_headers: Optional[Dict[str, str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Upload a PDF from a local path, cloud storage URI (via cloud_fetcher), or remote URL (multipart)."""
        resolved_type = self._detect_source_type(source, source_type)
        max_bytes = self.config.max_upload_mb * 1024 * 1024

        if resolved_type == "local":
            path = validate_local_path(source, allowed_dir=self.config.allowed_upload_dir, must_exist=True)
            return self._upload_pdf_multipart(
                path.name,
                path.read_bytes(),
                title=title or path.stem,
                metadata=metadata,
                idempotency_key=idempotency_key,
            )

        if resolved_type in {"s3", "gcs", "azure_blob"}:
            if self.cloud_fetcher is None:
                raise ValidationError(
                    f"Cloud storage URI ({resolved_type}) requires a configured cloud_fetcher callback on ESignClient "
                    "or a presigned HTTPS URL."
                )
            filename, pdf_bytes = self.cloud_fetcher(source, auth_headers)
            return self._upload_pdf_multipart(
                filename,
                pdf_bytes,
                title=title,
                metadata=metadata,
                idempotency_key=idempotency_key,
            )

        # Remote HTTP/HTTPS URL -> download safely (SSRF, redirect, DNS-rebinding, size, PDF check) & upload multipart!
        filename, pdf_bytes = download_remote_pdf_safely(
            source,
            max_bytes=max_bytes,
            allow_private_urls=self.config.allow_private_urls,
            auth_headers=auth_headers,
            timeout_seconds=self.config.timeout_seconds,
            session=self.session,
        )
        return self._upload_pdf_multipart(
            filename,
            pdf_bytes,
            title=title,
            metadata=metadata,
            idempotency_key=idempotency_key,
        )

    # --- Server-Side Human Approval Helper (Issue 16) ---

    def create_approval_request(
        self,
        *,
        action: str,
        request_id: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/approvals",
            json_body={"action": action, "request_id": request_id, "payload": payload or {}},
        )

    # --- Standard API Methods ---

    def analyze_document(
        self,
        document_id: str,
        *,
        field_types: Optional[List[str]] = None,
        include_acroform: bool = True,
        include_text_anchors: bool = True,
        model_provider: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "include_acroform": include_acroform,
            "include_text_anchors": include_text_anchors,
        }
        if field_types:
            payload["field_types"] = field_types
        if model_provider:
            payload["model_provider"] = model_provider
        return self._request("POST", f"/documents/{quote(document_id, safe='')}/analyze", json_body=payload)

    def configure_signature_fields(
        self,
        document_id: str,
        fields: List[Dict[str, Any]],
        *,
        replace_existing: bool = True,
        confirmation_token: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"fields": fields, "replace_existing": replace_existing}
        if confirmation_token:
            body["confirmation_token"] = confirmation_token
        return self._request(
            "PUT",
            f"/documents/{quote(document_id, safe='')}/fields",
            json_body=body,
            idempotency_key=idempotency_key,
        )

    def create_signature_request(
        self,
        title: str,
        *,
        document_id: Optional[str] = None,
        template_id: Optional[str] = None,
        workflow_mode: str = "sequential",
        signers: Optional[List[Dict[str, Any]]] = None,
        fields: Optional[List[Dict[str, Any]]] = None,
        email_subject: Optional[str] = None,
        email_message: Optional[str] = None,
        reminder_policy: Optional[Dict[str, Any]] = None,
        expires_at: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not document_id and not template_id:
            raise ValidationError("Either document_id or template_id must be provided.")
        payload: Dict[str, Any] = {"title": title, "workflow_mode": workflow_mode}
        for key, value in {
            "document_id": document_id,
            "template_id": template_id,
            "signers": signers,
            "fields": fields,
            "email_subject": email_subject,
            "email_message": email_message,
            "reminder_policy": reminder_policy,
            "expires_at": expires_at,
            "metadata": metadata,
        }.items():
            if value is not None:
                payload[key] = value
        return self._request("POST", "/signature-requests", json_body=payload, idempotency_key=idempotency_key)

    def add_signers(
        self,
        request_id: str,
        *,
        workflow_mode: str,
        signers: List[Dict[str, Any]],
        confirmation_token: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {"workflow_mode": workflow_mode, "signers": signers}
        if confirmation_token:
            body["confirmation_token"] = confirmation_token
        return self._request(
            "PUT",
            f"/signature-requests/{quote(request_id, safe='')}/signers",
            json_body=body,
            idempotency_key=idempotency_key,
        )

    def send_signature_request(
        self,
        request_id: str,
        *,
        email_subject: Optional[str] = None,
        email_message: Optional[str] = None,
        personalized_messages: Optional[Dict[str, str]] = None,
        confirmation_token: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        for key, value in {
            "email_subject": email_subject,
            "email_message": email_message,
            "personalized_messages": personalized_messages,
            "confirmation_token": confirmation_token,
        }.items():
            if value is not None:
                payload[key] = value
        return self._request(
            "POST",
            f"/signature-requests/{quote(request_id, safe='')}/send",
            json_body=payload,
            idempotency_key=idempotency_key,
        )

    def get_signature_status(self, request_id: str) -> Dict[str, Any]:
        return self._request("GET", f"/signature-requests/{quote(request_id, safe='')}")

    def send_reminder(
        self,
        request_id: str,
        *,
        signer_ids: Optional[List[str]] = None,
        message: Optional[str] = None,
        only_pending: bool = True,
        confirmation_token: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"only_pending": only_pending}
        if signer_ids:
            payload["signer_ids"] = signer_ids
        if message:
            payload["message"] = message
        if confirmation_token:
            payload["confirmation_token"] = confirmation_token
        return self._request(
            "POST",
            f"/signature-requests/{quote(request_id, safe='')}/remind",
            json_body=payload,
            idempotency_key=idempotency_key,
        )

    def cancel_signature_request(
        self,
        request_id: str,
        *,
        reason: Optional[str] = None,
        notify_signers: bool = True,
        confirmation_token: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"notify_signers": notify_signers}
        if reason:
            payload["reason"] = reason
        if confirmation_token:
            payload["confirmation_token"] = confirmation_token
        return self._request(
            "POST",
            f"/signature-requests/{quote(request_id, safe='')}/cancel",
            json_body=payload,
            idempotency_key=idempotency_key,
        )

    def download_signed_document(
        self,
        request_id: str,
        *,
        output_path: Optional[str] = None,
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        content, headers = self._request(
            "GET",
            f"/signature-requests/{quote(request_id, safe='')}/document",
            expect_bytes=True,
        )
        return self._finalize_pdf_download(request_id, content, headers, output_path, overwrite=overwrite)

    def download_audit_certificate(
        self,
        request_id: str,
        *,
        output_path: Optional[str] = None,
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        content, headers = self._request(
            "GET",
            f"/signature-requests/{quote(request_id, safe='')}/audit-certificate",
            expect_bytes=True,
        )
        return self._finalize_pdf_download(request_id, content, headers, output_path, overwrite=overwrite)

    def _finalize_pdf_download(
        self,
        request_id: str,
        content: bytes,
        headers: Any,
        output_path: Optional[str],
        *,
        overwrite: bool = False,
    ) -> Dict[str, Any]:
        computed_sha = compute_sha256_hex(content)
        expected_sha = headers.get("X-Content-SHA256")
        if expected_sha and expected_sha.lower() != computed_sha.lower():
            raise ESignError(
                "Downloaded PDF SHA-256 checksum mismatch.",
                error_code="INTEGRITY_CHECK_FAILED",
                details={"expected": expected_sha, "actual": computed_sha},
            )
        result: Dict[str, Any] = {
            "request_id": request_id,
            "sha256": computed_sha,
            "size_bytes": len(content),
            "integrity_verified": bool(expected_sha),
        }
        if output_path:
            dest = validate_local_path(
                output_path,
                allowed_dir=self.config.allowed_upload_dir,
                must_exist=False,
                require_pdf_extension=True,
                overwrite=overwrite,
            )
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content)
            result["saved_to"] = str(dest)
        return result

    def create_template(
        self,
        *,
        name: str,
        document_id: str,
        roles: List[str],
        fields: List[Dict[str, Any]],
        description: Optional[str] = None,
        default_workflow_mode: str = "sequential",
        default_reminder_policy: Optional[Dict[str, Any]] = None,
        default_expiration_days: int = 14,
        idempotency_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "name": name,
            "document_id": document_id,
            "roles": roles,
            "fields": fields,
            "default_workflow_mode": default_workflow_mode,
            "default_expiration_days": default_expiration_days,
        }
        if description:
            payload["description"] = description
        if default_reminder_policy:
            payload["default_reminder_policy"] = default_reminder_policy
        return self._request("POST", "/templates", json_body=payload, idempotency_key=idempotency_key)

    def list_documents(
        self,
        *,
        status: Optional[str] = None,
        search: Optional[str] = None,
        signer_email: Optional[str] = None,
        limit: int = 25,
        cursor: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"limit": limit}
        if status:
            params["status"] = status
        if search:
            params["search"] = search
        if signer_email:
            params["signer_email"] = signer_email
        if cursor:
            params["cursor"] = cursor
        return self._request("GET", "/documents", params=params)
