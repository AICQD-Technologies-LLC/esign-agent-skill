"""Open E-Sign — Universal, platform-agnostic electronic signature management skill."""

from .analyzer import (
    DeterministicPDFAnalyzer,
    DocumentAnalyzer,
    ModelAnalyzerProtocol,
)
from .client import ESignClient
from .config import ESignConfig
from .errors import (
    ESignError,
    AuthenticationError,
    ConfirmationRequiredError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitError,
    SecurityViolationError,
    ValidationError,
)
from .models import (
    FieldType,
    ReminderPolicy,
    SignatureField,
    SignatureStatus,
    SignerInput,
    WorkflowMode,
)
from .tools import TOOL_DEFINITIONS, ESignToolbox

__version__ = "1.0.0"

__all__ = [
    "ESignClient",
    "ESignConfig",
    "ESignError",
    "ESignToolbox",
    "AuthenticationError",
    "ConfirmationRequiredError",
    "DeterministicPDFAnalyzer",
    "DocumentAnalyzer",
    "FieldType",
    "ModelAnalyzerProtocol",
    "NotFoundError",
    "PermissionDeniedError",
    "RateLimitError",
    "ReminderPolicy",
    "SecurityViolationError",
    "SignatureField",
    "SignatureStatus",
    "SignerInput",
    "TOOL_DEFINITIONS",
    "ValidationError",
    "WorkflowMode",
]
