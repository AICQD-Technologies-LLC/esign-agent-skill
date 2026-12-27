"""Configuration loader for Open E-Sign client, toolbox, and MCP server."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Optional, Set

ALL_SCOPES: Set[str] = {
    "documents:read",
    "documents:write",
    "requests:read",
    "requests:write",
    "requests:send",
    "requests:cancel",
    "templates:write",
    "audit:read",
}


def _parse_bool(value: Optional[str], default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_scopes(value: Optional[str]) -> Set[str]:
    if not value or not value.strip():
        return set(ALL_SCOPES)
    return {item.strip() for item in value.split(",") if item.strip()}


@dataclass
class ESignConfig:
    """Platform-agnostic configuration for Open E-Sign.

    NOTE: The agent never holds a local confirmation secret. Sensitive actions
    (send, remind, cancel, active-request modifications) are approved exclusively
    by a signed-in human user via the server-side approval gate.
    """

    api_base_url: str = "https://sign.example.com/api/v1"
    auth_mode: Literal["bearer", "api_key"] = "bearer"
    api_key: Optional[str] = None
    api_key_header: str = "X-API-Key"
    workspace_id: Optional[str] = None
    scopes: Set[str] = field(default_factory=lambda: set(ALL_SCOPES))
    read_only: bool = False
    timeout_seconds: float = 30.0
    max_retries: int = 3
    backoff_base_seconds: float = 0.5
    # Required for any local file reads or writes (upload, local analyze, download).
    allowed_upload_dir: Optional[Path] = None
    allow_private_urls: bool = False
    max_upload_mb: int = 25

    def __post_init__(self) -> None:
        self.api_base_url = self.api_base_url.rstrip("/")
        if self.auth_mode not in {"bearer", "api_key"}:
            raise ValueError(f"Unsupported auth_mode: {self.auth_mode!r}")
        if self.allowed_upload_dir is not None:
            self.allowed_upload_dir = Path(self.allowed_upload_dir).expanduser().resolve()
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if self.max_retries < 0:
            raise ValueError("max_retries must be >= 0")
        if self.max_upload_mb <= 0:
            raise ValueError("max_upload_mb must be positive")

    @classmethod
    def from_env(cls) -> "ESignConfig":
        """Load configuration from standard ESIGN_* environment variables."""
        allowed_dir_raw = os.getenv("ESIGN_ALLOWED_UPLOAD_DIR", "").strip()
        auth_mode_raw = os.getenv("ESIGN_AUTH_MODE", "bearer").strip().lower()
        auth_mode: Literal["bearer", "api_key"] = "api_key" if auth_mode_raw == "api_key" else "bearer"
        return cls(
            api_base_url=os.getenv("ESIGN_API_BASE_URL", "https://sign.example.com/api/v1"),
            auth_mode=auth_mode,
            api_key=os.getenv("ESIGN_API_KEY") or None,
            api_key_header=os.getenv("ESIGN_API_KEY_HEADER", "X-API-Key"),
            workspace_id=os.getenv("ESIGN_WORKSPACE_ID") or None,
            scopes=_parse_scopes(os.getenv("ESIGN_SCOPES")),
            read_only=_parse_bool(os.getenv("ESIGN_READ_ONLY"), default=False),
            timeout_seconds=float(os.getenv("ESIGN_TIMEOUT_SECONDS", "30")),
            max_retries=int(os.getenv("ESIGN_MAX_RETRIES", "3")),
            backoff_base_seconds=float(os.getenv("ESIGN_BACKOFF_BASE_SECONDS", "0.5")),
            allowed_upload_dir=Path(allowed_dir_raw) if allowed_dir_raw else None,
            allow_private_urls=_parse_bool(os.getenv("ESIGN_ALLOW_PRIVATE_URLS"), default=False),
            max_upload_mb=int(os.getenv("ESIGN_MAX_UPLOAD_MB", "25")),
        )

    def build_auth_headers(self) -> dict[str, str]:
        """Build HTTP authentication and workspace headers."""
        headers: dict[str, str] = {}
        if self.api_key:
            if self.auth_mode == "bearer":
                headers["Authorization"] = f"Bearer {self.api_key}"
            else:
                headers[self.api_key_header] = self.api_key
        if self.workspace_id:
            headers["X-ESign-Workspace-Id"] = self.workspace_id
        return headers
