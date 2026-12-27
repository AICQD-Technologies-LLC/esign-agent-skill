"""Structured error hierarchy for Open E-Sign."""

from __future__ import annotations

from typing import Any, Dict, Optional


class ESignError(Exception):
    """Base exception for all Open E-Sign errors."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "ESIGN_ERROR",
        status_code: Optional[int] = None,
        retryable: bool = False,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.error_code = error_code
        self.status_code = status_code
        self.retryable = retryable
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "error_code": self.error_code,
            "message": self.message,
            "retryable": self.retryable,
        }
        if self.status_code is not None:
            payload["status_code"] = self.status_code
        if self.details:
            payload["details"] = self.details
        return payload


class ValidationError(ESignError):
    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="VALIDATION_ERROR",
            status_code=400,
            retryable=False,
            details=details,
        )


class AuthenticationError(ESignError):
    def __init__(self, message: str, *, status_code: int = 401, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="AUTHENTICATION_ERROR",
            status_code=status_code,
            retryable=False,
            details=details,
        )


class PermissionDeniedError(ESignError):
    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="PERMISSION_DENIED",
            status_code=403,
            retryable=False,
            details=details,
        )


class NotFoundError(ESignError):
    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="NOT_FOUND",
            status_code=404,
            retryable=False,
            details=details,
        )


class ConflictError(ESignError):
    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="CONFLICT",
            status_code=409,
            retryable=False,
            details=details,
        )


class RateLimitError(ESignError):
    def __init__(
        self,
        message: str,
        *,
        retry_after_seconds: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        merged = dict(details or {})
        if retry_after_seconds is not None:
            merged["retry_after_seconds"] = retry_after_seconds
        super().__init__(
            message,
            error_code="RATE_LIMITED",
            status_code=429,
            retryable=True,
            details=merged,
        )


class ServerError(ESignError):
    def __init__(self, message: str, *, status_code: int = 500, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="SERVER_ERROR",
            status_code=status_code,
            retryable=True,
            details=details,
        )


class TransportError(ESignError):
    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="TRANSPORT_ERROR",
            retryable=True,
            details=details,
        )


class SecurityViolationError(ESignError):
    def __init__(self, message: str, *, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(
            message,
            error_code="SECURITY_VIOLATION",
            status_code=403,
            retryable=False,
            details=details,
        )


class ConfirmationRequiredError(ESignError):
    """Raised when an action requires explicit human confirmation before execution."""

    def __init__(
        self,
        message: str,
        *,
        action: str,
        resource_id: str,
        confirmation_token: str,
        summary: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message,
            error_code="CONFIRMATION_REQUIRED",
            status_code=428,
            retryable=False,
            details={
                "action": action,
                "resource_id": resource_id,
                "confirmation_token": confirmation_token,
                "summary": summary or {},
            },
        )
        self.action = action
        self.resource_id = resource_id
        self.confirmation_token = confirmation_token
        self.summary = summary or {}
