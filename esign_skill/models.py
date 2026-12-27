"""Standardized Pydantic data models for Open E-Sign."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class SignatureStatus(str, Enum):
    DRAFT = "draft"
    SENT = "sent"
    VIEWED = "viewed"
    PARTIALLY_SIGNED = "partially_signed"
    COMPLETED = "completed"
    DECLINED = "declined"
    EXPIRED = "expired"
    CANCELED = "canceled"


ACTIVE_STATUSES = {
    SignatureStatus.SENT.value,
    SignatureStatus.VIEWED.value,
    SignatureStatus.PARTIALLY_SIGNED.value,
}


class WorkflowMode(str, Enum):
    SEQUENTIAL = "sequential"
    PARALLEL = "parallel"


class FieldType(str, Enum):
    SIGNATURE = "signature"
    INITIALS = "initials"
    NAME = "name"
    DATE = "date"
    TEXT = "text"


class SignatureField(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field_id: str = Field(min_length=1)
    field_type: FieldType
    page: int = Field(ge=1)
    x: float = Field(ge=0)
    y: float = Field(ge=0)
    width: float = Field(gt=0)
    height: float = Field(gt=0)
    signer_role: Optional[str] = None
    signer_id: Optional[str] = None
    label: Optional[str] = None
    required: bool = True
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    source: Optional[Literal["acroform", "text_anchor", "heuristic", "model", "user"]] = None


class SignerInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    signer_id: Optional[str] = None
    name: str = Field(min_length=1)
    email: str = Field(min_length=3)
    role: str = "signer"
    routing_order: int = Field(default=1, ge=1)
    message: Optional[str] = None
    require_otp: Optional[bool] = None

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        cleaned = v.strip()
        if not EMAIL_RE.match(cleaned):
            raise ValueError(f"Invalid email address: {v!r}")
        return cleaned


class ReminderPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    first_reminder_days: int = Field(default=3, ge=1, le=90)
    repeat_interval_days: int = Field(default=3, ge=1, le=90)
    max_reminders: int = Field(default=3, ge=0, le=10)


class AnalysisResult(BaseModel):
    """Output of PDF field analysis. Always marks document content as untrusted."""

    document_id: Optional[str] = None
    page_count: int = Field(ge=1)
    analyzer_used: str
    untrusted_content: Literal[True] = True
    security_warnings: List[str] = Field(default_factory=list)
    suggested_fields: List[SignatureField] = Field(default_factory=list)


class ToolResponse(BaseModel):
    """Standardized envelope returned by all 13 agent tools."""

    ok: bool
    tool: str
    data: Dict[str, Any] = Field(default_factory=dict)
    error: Optional[Dict[str, Any]] = None
    untrusted_content: bool = False
    confirmation_required: bool = False
    confirmation_token: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)
