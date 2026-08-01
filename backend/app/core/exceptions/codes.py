"""Structured error code system for Sentinel SIEM.

Defines a hierarchical error code system with category prefixes
and sequential numbering. Each code is globally unique and
maps to a specific error condition.

Code format: PREFIX-NNN
- PREFIX: 3-4 character category abbreviation
- NNN: Sequential number within the category

Examples:
    CFG-001: Configuration file not found
    AUTH-001: Authentication required
    DB-001: Database connection failed
    AI-001: AI provider unavailable
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final


@dataclass(frozen=True)
class ErrorCode:
    """Structured error code definition.

    Attributes:
        code: The unique error code (e.g., "CFG-001").
        prefix: The category prefix.
        number: The sequential number.
        title: Short title for the error.
        description: Detailed description.
        severity: Default severity level.
        category: Error category.
        retryable: Whether the error is retryable.
        http_status: Default HTTP status code.
    """

    code: str
    prefix: str
    number: int
    title: str
    description: str = ""
    severity: str = "medium"
    category: str = ""
    retryable: bool = False
    http_status: int = 500


# ── Configuration Errors ─────────────────────────────────

class ConfigErrors:
    """Configuration error codes (CFG-xxx)."""

    FILE_NOT_FOUND: Final[ErrorCode] = ErrorCode(
        code="CFG-001",
        prefix="CFG",
        number=1,
        title="Configuration file not found",
        description="The specified configuration file does not exist or is not readable.",
        severity="high",
        category="configuration",
        retryable=False,
        http_status=500,
    )

    INVALID_VALUE: Final[ErrorCode] = ErrorCode(
        code="CFG-002",
        prefix="CFG",
        number=2,
        title="Invalid configuration value",
        description="A configuration value does not meet validation requirements.",
        severity="medium",
        category="configuration",
        retryable=False,
        http_status=500,
    )

    MISSING_REQUIRED: Final[ErrorCode] = ErrorCode(
        code="CFG-003",
        prefix="CFG",
        number=3,
        title="Missing required configuration",
        description="A required configuration value is not set.",
        severity="high",
        category="configuration",
        retryable=False,
        http_status=500,
    )

    PARSE_ERROR: Final[ErrorCode] = ErrorCode(
        code="CFG-004",
        prefix="CFG",
        number=4,
        title="Configuration parse error",
        description="Failed to parse the configuration file.",
        severity="high",
        category="configuration",
        retryable=False,
        http_status=500,
    )

    ENVIRONMENT_ERROR: Final[ErrorCode] = ErrorCode(
        code="CFG-005",
        prefix="CFG",
        number=5,
        title="Environment configuration error",
        description="Configuration is invalid for the current environment.",
        severity="high",
        category="configuration",
        retryable=False,
        http_status=500,
    )


# ── Authentication Errors ────────────────────────────────

class AuthErrors:
    """Authentication error codes (AUTH-xxx)."""

    REQUIRED: Final[ErrorCode] = ErrorCode(
        code="AUTH-001",
        prefix="AUTH",
        number=1,
        title="Authentication required",
        description="The request requires authentication.",
        severity="medium",
        category="authentication",
        retryable=False,
        http_status=401,
    )

    INVALID_CREDENTIALS: Final[ErrorCode] = ErrorCode(
        code="AUTH-002",
        prefix="AUTH",
        number=2,
        title="Invalid credentials",
        description="The provided credentials are invalid.",
        severity="medium",
        category="authentication",
        retryable=False,
        http_status=401,
    )

    TOKEN_EXPIRED: Final[ErrorCode] = ErrorCode(
        code="AUTH-003",
        prefix="AUTH",
        number=3,
        title="Token expired",
        description="The authentication token has expired.",
        severity="low",
        category="authentication",
        retryable=True,
        http_status=401,
    )

    TOKEN_INVALID: Final[ErrorCode] = ErrorCode(
        code="AUTH-004",
        prefix="AUTH",
        number=4,
        title="Invalid token",
        description="The authentication token is invalid or malformed.",
        severity="medium",
        category="authentication",
        retryable=False,
        http_status=401,
    )

    ACCOUNT_LOCKED: Final[ErrorCode] = ErrorCode(
        code="AUTH-005",
        prefix="AUTH",
        number=5,
        title="Account locked",
        description="The account has been locked due to too many failed attempts.",
        severity="high",
        category="authentication",
        retryable=False,
        http_status=401,
    )

    MFA_REQUIRED: Final[ErrorCode] = ErrorCode(
        code="AUTH-006",
        prefix="AUTH",
        number=6,
        title="Multi-factor authentication required",
        description="The request requires multi-factor authentication.",
        severity="medium",
        category="authentication",
        retryable=False,
        http_status=401,
    )

    MFA_INVALID: Final[ErrorCode] = ErrorCode(
        code="AUTH-007",
        prefix="AUTH",
        number=7,
        title="Invalid MFA code",
        description="The provided MFA code is invalid.",
        severity="medium",
        category="authentication",
        retryable=True,
        http_status=401,
    )


# ── Database Errors ──────────────────────────────────────

class DatabaseErrors:
    """Database error codes (DB-xxx)."""

    CONNECTION_FAILED: Final[ErrorCode] = ErrorCode(
        code="DB-001",
        prefix="DB",
        number=1,
        title="Database connection failed",
        description="Failed to establish a database connection.",
        severity="critical",
        category="database",
        retryable=True,
        http_status=503,
    )

    QUERY_FAILED: Final[ErrorCode] = ErrorCode(
        code="DB-002",
        prefix="DB",
        number=2,
        title="Query execution failed",
        description="A database query failed to execute.",
        severity="high",
        category="database",
        retryable=True,
        http_status=500,
    )

    CONSTRAINT_VIOLATION: Final[ErrorCode] = ErrorCode(
        code="DB-003",
        prefix="DB",
        number=3,
        title="Constraint violation",
        description="A database constraint was violated.",
        severity="medium",
        category="database",
        retryable=False,
        http_status=409,
    )

    TIMEOUT: Final[ErrorCode] = ErrorCode(
        code="DB-004",
        prefix="DB",
        number=4,
        title="Database timeout",
        description="The database operation timed out.",
        severity="high",
        category="database",
        retryable=True,
        http_status=504,
    )

    POOL_EXHAUSTED: Final[ErrorCode] = ErrorCode(
        code="DB-005",
        prefix="DB",
        number=5,
        title="Connection pool exhausted",
        description="All database connections are in use.",
        severity="high",
        category="database",
        retryable=True,
        http_status=503,
    )


# ── Network Errors ───────────────────────────────────────

class NetworkErrors:
    """Network error codes (NET-xxx)."""

    CONNECTION_REFUSED: Final[ErrorCode] = ErrorCode(
        code="NET-001",
        prefix="NET",
        number=1,
        title="Connection refused",
        description="The remote server refused the connection.",
        severity="high",
        category="network",
        retryable=True,
        http_status=502,
    )

    TIMEOUT: Final[ErrorCode] = ErrorCode(
        code="NET-002",
        prefix="NET",
        number=2,
        title="Network timeout",
        description="The network operation timed out.",
        severity="high",
        category="network",
        retryable=True,
        http_status=504,
    )

    DNS_RESOLUTION: Final[ErrorCode] = ErrorCode(
        code="NET-003",
        prefix="NET",
        number=3,
        title="DNS resolution failed",
        description="Failed to resolve the hostname.",
        severity="high",
        category="network",
        retryable=True,
        http_status=502,
    )

    SSL_ERROR: Final[ErrorCode] = ErrorCode(
        code="NET-004",
        prefix="NET",
        number=4,
        title="SSL/TLS error",
        description="An SSL/TLS handshake or certificate error occurred.",
        severity="critical",
        category="network",
        retryable=False,
        http_status=502,
    )


# ── AI Provider Errors ───────────────────────────────────

class AIErrors:
    """AI provider error codes (AI-xxx)."""

    PROVIDER_UNAVAILABLE: Final[ErrorCode] = ErrorCode(
        code="AI-001",
        prefix="AI",
        number=1,
        title="AI provider unavailable",
        description="The AI provider is currently unavailable.",
        severity="high",
        category="ai",
        retryable=True,
        http_status=502,
    )

    RATE_LIMITED: Final[ErrorCode] = ErrorCode(
        code="AI-002",
        prefix="AI",
        number=2,
        title="AI rate limit exceeded",
        description="The AI provider rate limit has been exceeded.",
        severity="medium",
        category="ai",
        retryable=True,
        http_status=429,
    )

    INVALID_REQUEST: Final[ErrorCode] = ErrorCode(
        code="AI-003",
        prefix="AI",
        number=3,
        title="Invalid AI request",
        description="The request to the AI provider is invalid.",
        severity="medium",
        category="ai",
        retryable=False,
        http_status=400,
    )

    PROCESSING_FAILED: Final[ErrorCode] = ErrorCode(
        code="AI-004",
        prefix="AI",
        number=4,
        title="AI processing failed",
        description="The AI provider failed to process the request.",
        severity="high",
        category="ai",
        retryable=True,
        http_status=500,
    )

    MODEL_NOT_FOUND: Final[ErrorCode] = ErrorCode(
        code="AI-005",
        prefix="AI",
        number=5,
        title="AI model not found",
        description="The specified AI model does not exist.",
        severity="medium",
        category="ai",
        retryable=False,
        http_status=404,
    )

    QUOTA_EXCEEDED: Final[ErrorCode] = ErrorCode(
        code="AI-006",
        prefix="AI",
        number=6,
        title="AI quota exceeded",
        description="The AI provider quota has been exceeded.",
        severity="high",
        category="ai",
        retryable=False,
        http_status=429,
    )


# ── Plugin Errors ────────────────────────────────────────

class PluginErrors:
    """Plugin error codes (PLUG-xxx)."""

    NOT_FOUND: Final[ErrorCode] = ErrorCode(
        code="PLUG-001",
        prefix="PLUG",
        number=1,
        title="Plugin not found",
        description="The specified plugin does not exist.",
        severity="medium",
        category="plugin",
        retryable=False,
        http_status=404,
    )

    LOAD_FAILED: Final[ErrorCode] = ErrorCode(
        code="PLUG-002",
        prefix="PLUG",
        number=2,
        title="Plugin load failed",
        description="Failed to load the plugin.",
        severity="high",
        category="plugin",
        retryable=False,
        http_status=500,
    )

    INITIALIZATION_FAILED: Final[ErrorCode] = ErrorCode(
        code="PLUG-003",
        prefix="PLUG",
        number=3,
        title="Plugin initialization failed",
        description="The plugin failed to initialize.",
        severity="high",
        category="plugin",
        retryable=False,
        http_status=500,
    )

    DEPENDENCY_MISSING: Final[ErrorCode] = ErrorCode(
        code="PLUG-004",
        prefix="PLUG",
        number=4,
        title="Plugin dependency missing",
        description="A required dependency for the plugin is not installed.",
        severity="high",
        category="plugin",
        retryable=False,
        http_status=500,
    )

    VERSION_INCOMPATIBLE: Final[ErrorCode] = ErrorCode(
        code="PLUG-005",
        prefix="PLUG",
        number=5,
        title="Plugin version incompatible",
        description="The plugin version is incompatible with the host.",
        severity="medium",
        category="plugin",
        retryable=False,
        http_status=500,
    )

    EXECUTION_FAILED: Final[ErrorCode] = ErrorCode(
        code="PLUG-006",
        prefix="PLUG",
        number=6,
        title="Plugin execution failed",
        description="The plugin failed during execution.",
        severity="high",
        category="plugin",
        retryable=True,
        http_status=500,
    )


# ── Queue Errors ─────────────────────────────────────────

class QueueErrors:
    """Queue error codes (QUEUE-xxx)."""

    CONNECTION_FAILED: Final[ErrorCode] = ErrorCode(
        code="QUEUE-001",
        prefix="QUEUE",
        number=1,
        title="Queue connection failed",
        description="Failed to connect to the message queue.",
        severity="critical",
        category="queue",
        retryable=True,
        http_status=503,
    )

    PUBLISH_FAILED: Final[ErrorCode] = ErrorCode(
        code="QUEUE-002",
        prefix="QUEUE",
        number=2,
        title="Message publish failed",
        description="Failed to publish a message to the queue.",
        severity="high",
        category="queue",
        retryable=True,
        http_status=500,
    )

    CONSUME_FAILED: Final[ErrorCode] = ErrorCode(
        code="QUEUE-003",
        prefix="QUEUE",
        number=3,
        title="Message consumption failed",
        description="Failed to consume a message from the queue.",
        severity="high",
        category="queue",
        retryable=True,
        http_status=500,
    )

    QUEUE_FULL: Final[ErrorCode] = ErrorCode(
        code="QUEUE-004",
        prefix="QUEUE",
        number=4,
        title="Queue full",
        description="The message queue is full.",
        severity="high",
        category="queue",
        retryable=True,
        http_status=503,
    )

    SERIALIZATION_FAILED: Final[ErrorCode] = ErrorCode(
        code="QUEUE-005",
        prefix="QUEUE",
        number=5,
        title="Message serialization failed",
        description="Failed to serialize the message for the queue.",
        severity="medium",
        category="queue",
        retryable=False,
        http_status=500,
    )


# ── Validation Errors ────────────────────────────────────

class ValidationErrors:
    """Validation error codes (VAL-xxx)."""

    REQUIRED: Final[ErrorCode] = ErrorCode(
        code="VAL-001",
        prefix="VAL",
        number=1,
        title="Required field missing",
        description="A required field is missing or empty.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=422,
    )

    INVALID_FORMAT: Final[ErrorCode] = ErrorCode(
        code="VAL-002",
        prefix="VAL",
        number=2,
        title="Invalid field format",
        description="A field value does not match the expected format.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=422,
    )

    OUT_OF_RANGE: Final[ErrorCode] = ErrorCode(
        code="VAL-003",
        prefix="VAL",
        number=3,
        title="Value out of range",
        description="A field value is outside the allowed range.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=422,
    )

    TOO_LONG: Final[ErrorCode] = ErrorCode(
        code="VAL-004",
        prefix="VAL",
        number=4,
        title="Value too long",
        description="A field value exceeds the maximum length.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=422,
    )

    TOO_SHORT: Final[ErrorCode] = ErrorCode(
        code="VAL-005",
        prefix="VAL",
        number=5,
        title="Value too short",
        description="A field value is below the minimum length.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=422,
    )

    DUPLICATE: Final[ErrorCode] = ErrorCode(
        code="VAL-006",
        prefix="VAL",
        number=6,
        title="Duplicate value",
        description="The value already exists and duplicates are not allowed.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=409,
    )

    INVALID_ENUM: Final[ErrorCode] = ErrorCode(
        code="VAL-007",
        prefix="VAL",
        number=7,
        title="Invalid enum value",
        description="The value is not one of the allowed enum values.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=422,
    )

    INVALID_REFERENCE: Final[ErrorCode] = ErrorCode(
        code="VAL-008",
        prefix="VAL",
        number=8,
        title="Invalid reference",
        description="The referenced resource does not exist.",
        severity="low",
        category="validation",
        retryable=False,
        http_status=404,
    )


# ── API Errors ───────────────────────────────────────────

class APIErrors:
    """API error codes (API-xxx)."""

    NOT_FOUND: Final[ErrorCode] = ErrorCode(
        code="API-001",
        prefix="API",
        number=1,
        title="Resource not found",
        description="The requested resource does not exist.",
        severity="low",
        category="api",
        retryable=False,
        http_status=404,
    )

    METHOD_NOT_ALLOWED: Final[ErrorCode] = ErrorCode(
        code="API-002",
        prefix="API",
        number=2,
        title="Method not allowed",
        description="The HTTP method is not allowed for this resource.",
        severity="low",
        category="api",
        retryable=False,
        http_status=405,
    )

    RATE_LIMITED: Final[ErrorCode] = ErrorCode(
        code="API-003",
        prefix="API",
        number=3,
        title="Rate limit exceeded",
        description="Too many requests. Please try again later.",
        severity="medium",
        category="api",
        retryable=True,
        http_status=429,
    )

    PAYLOAD_TOO_LARGE: Final[ErrorCode] = ErrorCode(
        code="API-004",
        prefix="API",
        number=4,
        title="Payload too large",
        description="The request payload exceeds the maximum size.",
        severity="low",
        category="api",
        retryable=False,
        http_status=413,
    )

    UNSUPPORTED_MEDIA_TYPE: Final[ErrorCode] = ErrorCode(
        code="API-005",
        prefix="API",
        number=5,
        title="Unsupported media type",
        description="The request content type is not supported.",
        severity="low",
        category="api",
        retryable=False,
        http_status=415,
    )

    INTERNAL_ERROR: Final[ErrorCode] = ErrorCode(
        code="API-006",
        prefix="API",
        number=6,
        title="Internal server error",
        description="An unexpected error occurred on the server.",
        severity="critical",
        category="api",
        retryable=False,
        http_status=500,
    )


# ── Reporting Errors ─────────────────────────────────────

class ReportingErrors:
    """Reporting error codes (REP-xxx)."""

    GENERATION_FAILED: Final[ErrorCode] = ErrorCode(
        code="REP-001",
        prefix="REP",
        number=1,
        title="Report generation failed",
        description="Failed to generate the report.",
        severity="medium",
        category="reporting",
        retryable=True,
        http_status=500,
    )

    TEMPLATE_NOT_FOUND: Final[ErrorCode] = ErrorCode(
        code="REP-002",
        prefix="REP",
        number=2,
        title="Report template not found",
        description="The specified report template does not exist.",
        severity="medium",
        category="reporting",
        retryable=False,
        http_status=404,
    )

    EXPORT_FAILED: Final[ErrorCode] = ErrorCode(
        code="REP-003",
        prefix="REP",
        number=3,
        title="Report export failed",
        description="Failed to export the report in the requested format.",
        severity="medium",
        category="reporting",
        retryable=True,
        http_status=500,
    )


# ── Security Errors ──────────────────────────────────────

class SecurityErrors:
    """Security error codes (SEC-xxx)."""

    PERMISSION_DENIED: Final[ErrorCode] = ErrorCode(
        code="SEC-001",
        prefix="SEC",
        number=1,
        title="Permission denied",
        description="You do not have permission to perform this action.",
        severity="medium",
        category="security",
        retryable=False,
        http_status=403,
    )

    RATE_LIMITED: Final[ErrorCode] = ErrorCode(
        code="SEC-002",
        prefix="SEC",
        number=2,
        title="Security rate limit exceeded",
        description="Too many security-related requests.",
        severity="high",
        category="security",
        retryable=True,
        http_status=429,
    )

    SUSPICIOUS_ACTIVITY: Final[ErrorCode] = ErrorCode(
        code="SEC-003",
        prefix="SEC",
        number=3,
        title="Suspicious activity detected",
        description="Suspicious activity has been detected.",
        severity="critical",
        category="security",
        retryable=False,
        http_status=403,
    )

    TOKEN_REVOKED: Final[ErrorCode] = ErrorCode(
        code="SEC-004",
        prefix="SEC",
        number=4,
        title="Token revoked",
        description="The authentication token has been revoked.",
        severity="medium",
        category="security",
        retryable=False,
        http_status=401,
    )


# ── Assessment Errors ────────────────────────────────────

class AssessmentErrors:
    """Assessment error codes (SCAN-xxx)."""

    NOT_FOUND: Final[ErrorCode] = ErrorCode(
        code="SCAN-001",
        prefix="SCAN",
        number=1,
        title="Assessment not found",
        description="The specified assessment does not exist.",
        severity="medium",
        category="assessment",
        retryable=False,
        http_status=404,
    )

    EXECUTION_FAILED: Final[ErrorCode] = ErrorCode(
        code="SCAN-002",
        prefix="SCAN",
        number=2,
        title="Assessment execution failed",
        description="The assessment failed during execution.",
        severity="high",
        category="assessment",
        retryable=True,
        http_status=500,
    )

    TIMEOUT: Final[ErrorCode] = ErrorCode(
        code="SCAN-003",
        prefix="SCAN",
        number=3,
        title="Assessment timeout",
        description="The assessment execution timed out.",
        severity="high",
        category="assessment",
        retryable=True,
        http_status=504,
    )


# ── Code Registry ────────────────────────────────────────

_ERROR_CODE_REGISTRY: dict[str, ErrorCode] = {}


def _register_codes(*error_classes: type) -> None:
    """Register all error codes from error code classes."""
    for cls in error_classes:
        for attr_name in dir(cls):
            attr_value = getattr(cls, attr_name)
            if isinstance(attr_value, ErrorCode):
                _ERROR_CODE_REGISTRY[attr_value.code] = attr_value


# Register all codes at import time
_register_codes(
    ConfigErrors,
    AuthErrors,
    DatabaseErrors,
    NetworkErrors,
    AIErrors,
    PluginErrors,
    QueueErrors,
    ValidationErrors,
    APIErrors,
    ReportingErrors,
    SecurityErrors,
    AssessmentErrors,
)


def get_error_code(code: str) -> ErrorCode | None:
    """Look up an error code by its string value.

    Args:
        code: The error code string (e.g., "CFG-001").

    Returns:
        The ErrorCode definition, or None if not found.
    """
    return _ERROR_CODE_REGISTRY.get(code)


def get_all_codes() -> dict[str, ErrorCode]:
    """Return all registered error codes.

    Returns:
        Dictionary mapping code strings to ErrorCode definitions.
    """
    return dict(_ERROR_CODE_REGISTRY)
