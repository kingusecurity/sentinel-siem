"""Logging-specific exceptions for Sentinel SIEM.

Defines the exception hierarchy for the logging infrastructure.
These exceptions are used internally by the logging system and
should not propagate to application code.
"""

from __future__ import annotations

from typing import Any


class LoggingError(Exception):
    """Base exception for all logging infrastructure errors."""

    def __init__(
        self,
        message: str,
        logger_name: str | None = None,
        cause: Exception | None = None,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            logger_name: The logger that encountered the error.
            cause: The original exception, if any.
        """
        self.logger_name = logger_name
        self.cause = cause
        super().__init__(message)


class HandlerError(LoggingError):
    """Raised when a log handler fails to process a record."""

    def __init__(
        self,
        message: str,
        handler_name: str | None = None,
        record_data: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            handler_name: The handler that failed.
            record_data: The log record data that caused the failure.
            **kwargs: Additional keyword arguments.
        """
        self.handler_name = handler_name
        self.record_data = record_data or {}
        super().__init__(message, **kwargs)


class FormatterError(LoggingError):
    """Raised when a log formatter fails to format a record."""

    def __init__(
        self,
        message: str,
        formatter_name: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            formatter_name: The formatter that failed.
            **kwargs: Additional keyword arguments.
        """
        self.formatter_name = formatter_name
        super().__init__(message, **kwargs)


class RedactionError(LoggingError):
    """Raised when the redaction engine encounters an error."""

    def __init__(
        self,
        message: str,
        pattern_name: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            pattern_name: The redaction pattern that failed.
            **kwargs: Additional keyword arguments.
        """
        self.pattern_name = pattern_name
        super().__init__(message, **kwargs)


class ContextError(LoggingError):
    """Raised when context propagation fails."""

    def __init__(
        self,
        message: str,
        context_key: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            context_key: The context key that caused the error.
            **kwargs: Additional keyword arguments.
        """
        self.context_key = context_key
        super().__init__(message, **kwargs)


class ConfigurationError(LoggingError):
    """Raised when logging configuration is invalid."""

    def __init__(
        self,
        message: str,
        config_key: str | None = None,
        config_value: Any = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            config_key: The configuration key that is invalid.
            config_value: The invalid configuration value.
            **kwargs: Additional keyword arguments.
        """
        self.config_key = config_key
        self.config_value = config_value
        super().__init__(message, **kwargs)


class AuditError(LoggingError):
    """Raised when audit logging fails.

    Audit log failures are critical — they may indicate
    compliance violations or system integrity issues.
    """

    def __init__(
        self,
        message: str,
        audit_action: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            audit_action: The audit action that failed to log.
            **kwargs: Additional keyword arguments.
        """
        self.audit_action = audit_action
        super().__init__(message, **kwargs)


class SecurityLoggingError(LoggingError):
    """Raised when security event logging fails.

    Security logging failures are critical — they may indicate
    active attacks or system compromise.
    """

    def __init__(
        self,
        message: str,
        security_event: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the exception.

        Args:
            message: Human-readable error description.
            security_event: The security event that failed to log.
            **kwargs: Additional keyword arguments.
        """
        self.security_event = security_event
        super().__init__(message, **kwargs)
