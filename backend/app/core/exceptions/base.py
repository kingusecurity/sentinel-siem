"""Enterprise base exception for Sentinel SIEM.

Defines the single root exception class from which all custom
exceptions inherit. Provides a rich, structured error model
suitable for enterprise logging, auditing, and API responses.

Design decisions:
- Single base class for all exceptions (单一真相源)
- Immutable after creation (prevents accidental mutation)
- Rich context without exposing internals to users
- Structured for machine consumption (JSON, Problem Details)
- Human-friendly messages for UI display
- Correlation ID for distributed tracing
- Causal chain preserved (cause → exception)
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.core.exceptions.constants import (
    Category,
    ExceptionLogLevel,
    HttpStatus,
    Severity,
    MAX_CONTEXT_DEPTH,
    MAX_ERROR_MESSAGE_LENGTH,
    MAX_TECHNICAL_DETAILS_LENGTH,
    MAX_USER_MESSAGE_LENGTH,
)


@dataclass(frozen=True)
class ErrorContext:
    """Immutable context for an exception.

    Carries request-level and operation-level context without
    coupling to any specific framework.

    Attributes:
        correlation_id: Request correlation ID for tracing.
        request_id: Unique request identifier.
        user_id: Authenticated user ID.
        tenant_id: Multi-tenant identifier.
        session_id: User session identifier.
        trace_id: Distributed tracing trace ID.
        span_id: Distributed tracing span ID.
        operation: The operation being performed.
        resource: The resource being operated on.
        service_name: The originating service.
        environment: Deployment environment.
        extra: Additional context key-value pairs.
    """

    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str | None = None
    user_id: str | None = None
    tenant_id: str | None = None
    session_id: str | None = None
    trace_id: str | None = None
    span_id: str | None = None
    operation: str | None = None
    resource: str | None = None
    service_name: str | None = None
    environment: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization.

        Only includes non-None values to keep output clean.
        """
        result: dict[str, Any] = {"correlation_id": self.correlation_id}
        optional = [
            "request_id", "user_id", "tenant_id", "session_id",
            "trace_id", "span_id", "operation", "resource",
            "service_name", "environment",
        ]
        for key in optional:
            value = getattr(self, key)
            if value is not None:
                result[key] = value
        if self.extra:
            result["extra"] = dict(self.extra)
        return result


class SentinelException(Exception):
    """Enterprise base exception for Sentinel SIEM.

    Every custom exception in the platform must inherit from this class.
    It provides a structured error model suitable for:

    - Enterprise logging and auditing
    - RFC 7807 Problem Details responses
    - Structured error catalogs
    - Distributed tracing correlation
    - Recovery strategy selection

    Attributes:
        error_code: Structured error code (e.g., "CFG-001").
        message: Technical error message (for developers).
        user_message: User-friendly message (for UI display).
        technical_details: Detailed technical information.
        severity: Error severity level.
        category: Error category namespace.
        timestamp: When the error occurred.
        context: Request/operation context.
        cause: The original exception that caused this error.
        retryable: Whether the operation can be retried.
        http_status: Default HTTP status code.
        log_level: Recommended logging level.
        metadata: Additional error metadata.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        user_message: str | None = None,
        technical_details: str | None = None,
        severity: str = Severity.MEDIUM,
        category: str = Category.APPLICATION,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        retryable: bool = False,
        http_status: int | None = None,
        log_level: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Technical error message.
            error_code: Structured error code.
            user_message: User-friendly message.
            technical_details: Detailed technical information.
            severity: Error severity.
            category: Error category.
            context: Request/operation context.
            cause: The original exception.
            retryable: Whether the operation is retryable.
            http_status: Default HTTP status code.
            log_level: Recommended logging level.
            metadata: Additional metadata.
        """
        # Truncate long messages
        self._message = message[:MAX_ERROR_MESSAGE_LENGTH]
        self._user_message = (
            user_message[:MAX_USER_MESSAGE_LENGTH] if user_message else None
        )
        self._technical_details = (
            technical_details[:MAX_TECHNICAL_DETAILS_LENGTH]
            if technical_details
            else None
        )

        self._error_code = error_code
        self._severity = Severity.from_str(severity) if severity else Severity.MEDIUM
        self._category = category
        self._timestamp = datetime.now(timezone.utc)
        self._context = context or ErrorContext()
        self._cause = cause
        self._retryable = retryable
        self._http_status = http_status or HttpStatus.DEFAULTS.get(category, 500)
        self._log_level = log_level or ExceptionLogLevel.DEFAULTS.get(category, "error")
        self._metadata = dict(metadata) if metadata else {}

        # Pass cause to Python's exception mechanism
        super().__init__(self._message)
        if cause is not None:
            self.__cause__ = cause

    # ── Properties ────────────────────────────────────────

    @property
    def error_code(self) -> str | None:
        """Return the structured error code."""
        return self._error_code

    @property
    def message(self) -> str:
        """Return the technical error message."""
        return self._message

    @property
    def user_message(self) -> str:
        """Return the user-friendly message.

        Falls back to the technical message if no user message
        is set.
        """
        return self._user_message or self._message

    @property
    def technical_details(self) -> str | None:
        """Return the technical details."""
        return self._technical_details

    @property
    def severity(self) -> str:
        """Return the error severity."""
        return self._severity

    @property
    def category(self) -> str:
        """Return the error category."""
        return self._category

    @property
    def timestamp(self) -> datetime:
        """Return when the error occurred."""
        return self._timestamp

    @property
    def context(self) -> ErrorContext:
        """Return the error context."""
        return self._context

    @property
    def cause(self) -> Exception | None:
        """Return the original exception."""
        return self._cause

    @property
    def retryable(self) -> bool:
        """Return whether the operation is retryable."""
        return self._retryable

    @property
    def http_status(self) -> int:
        """Return the default HTTP status code."""
        return self._http_status

    @property
    def log_level(self) -> str:
        """Return the recommended logging level."""
        return self._log_level

    @property
    def metadata(self) -> dict[str, Any]:
        """Return the error metadata."""
        return dict(self._metadata)

    @property
    def correlation_id(self) -> str:
        """Return the correlation ID from context."""
        return self._context.correlation_id

    # ── Serialization ─────────────────────────────────────

    def to_dict(self) -> dict[str, Any]:
        """Serialize the exception to a dictionary.

        Suitable for JSON serialization and structured logging.

        Returns:
            Dictionary representation of the exception.
        """
        result: dict[str, Any] = {
            "error": {
                "code": self._error_code,
                "message": self._message,
                "user_message": self.user_message,
                "severity": self._severity,
                "category": self._category,
                "timestamp": self._timestamp.isoformat(),
                "retryable": self._retryable,
                "http_status": self._http_status,
            },
            "context": self._context.to_dict(),
        }

        if self._technical_details:
            result["error"]["technical_details"] = self._technical_details

        if self._metadata:
            result["error"]["metadata"] = self._metadata

        if self._cause:
            result["error"]["cause"] = {
                "type": type(self._cause).__name__,
                "message": str(self._cause),
            }

        return result

    def to_log_dict(self) -> dict[str, Any]:
        """Serialize for structured logging.

        Includes all fields for debugging and auditing.

        Returns:
            Dictionary optimized for log output.
        """
        result = self.to_dict()
        result["error"]["log_level"] = self._log_level
        return result

    # ── Representation ────────────────────────────────────

    def __str__(self) -> str:
        """Human-readable string representation."""
        parts = [self._message]
        if self._error_code:
            parts.insert(0, f"[{self._error_code}]")
        if self.user_message and self.user_message != self._message:
            parts.append(f" ({self.user_message})")
        return " ".join(parts)

    def __repr__(self) -> str:
        """Developer representation."""
        return (
            f"{type(self).__name__}("
            f"error_code={self._error_code!r}, "
            f"message={self._message!r}, "
            f"severity={self._severity!r}, "
            f"category={self._category!r}"
            f")"
        )

    # ── Context Manager ───────────────────────────────────

    def with_context(self, **kwargs: Any) -> SentinelException:
        """Create a new exception with updated context.

        Returns a new exception instance with the specified
        context values merged in.

        Args:
            **kwargs: Context values to update.

        Returns:
            A new exception instance with updated context.
        """
        current_dict = self._context.to_dict()
        current_dict["extra"].update(kwargs)
        new_context = ErrorContext(
            correlation_id=current_dict.get("correlation_id", str(uuid.uuid4())),
            request_id=current_dict.get("request_id"),
            user_id=current_dict.get("user_id"),
            tenant_id=current_dict.get("tenant_id"),
            session_id=current_dict.get("session_id"),
            trace_id=current_dict.get("trace_id"),
            span_id=current_dict.get("span_id"),
            operation=current_dict.get("operation"),
            resource=current_dict.get("resource"),
            service_name=current_dict.get("service_name"),
            environment=current_dict.get("environment"),
            extra=current_dict.get("extra", {}),
        )

        return type(self)(
            message=self._message,
            error_code=self._error_code,
            user_message=self._user_message,
            technical_details=self._technical_details,
            severity=self._severity,
            category=self._category,
            context=new_context,
            cause=self._cause,
            retryable=self._retryable,
            http_status=self._http_status,
            log_level=self._log_level,
            metadata=self._metadata,
        )

    def with_metadata(self, **kwargs: Any) -> SentinelException:
        """Create a new exception with additional metadata.

        Args:
            **kwargs: Metadata key-value pairs.

        Returns:
            A new exception instance with updated metadata.
        """
        new_metadata = {**self._metadata, **kwargs}
        return type(self)(
            message=self._message,
            error_code=self._error_code,
            user_message=self._user_message,
            technical_details=self._technical_details,
            severity=self._severity,
            category=self._category,
            context=self._context,
            cause=self._cause,
            retryable=self._retryable,
            http_status=self._http_status,
            log_level=self._log_level,
            metadata=new_metadata,
        )
