"""Exception serializer for Sentinel SIEM.

Provides serialization of enterprise exceptions to multiple
formats: JSON, dictionary, structured logging format, and
future formats (protobuf, MessagePack).
"""

from __future__ import annotations

import json
from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException


class ExceptionSerializer:
    """Serializes enterprise exceptions to multiple formats.

    Example:
        serializer = ExceptionSerializer()

        # To dictionary
        data = serializer.to_dict(exc)

        # To JSON
        json_str = serializer.to_json(exc)

        # To log-friendly format
        log_data = serializer.to_log_dict(exc)
    """

    def to_dict(
        self,
        exc: SentinelException,
        include_context: bool = True,
        include_metadata: bool = True,
        include_cause: bool = True,
    ) -> dict[str, Any]:
        """Serialize an exception to a dictionary.

        Args:
            exc: The exception to serialize.
            include_context: Whether to include error context.
            include_metadata: Whether to include metadata.
            include_cause: Whether to include the cause chain.

        Returns:
            Dictionary representation of the exception.
        """
        result: dict[str, Any] = {
            "error": {
                "code": exc.error_code,
                "message": exc.message,
                "user_message": exc.user_message,
                "severity": exc.severity,
                "category": exc.category,
                "timestamp": exc.timestamp.isoformat(),
                "retryable": exc.retryable,
                "http_status": exc.http_status,
                "log_level": exc.log_level,
            }
        }

        if exc.technical_details:
            result["error"]["technical_details"] = exc.technical_details

        if include_context:
            result["context"] = exc.context.to_dict()

        if include_metadata and exc.metadata:
            result["error"]["metadata"] = exc.metadata

        if include_cause and exc.cause:
            result["error"]["cause"] = {
                "type": type(exc.cause).__name__,
                "message": str(exc.cause),
            }

        return result

    def to_json(
        self,
        exc: SentinelException,
        indent: int | None = None,
        **kwargs: Any,
    ) -> str:
        """Serialize an exception to JSON.

        Args:
            exc: The exception to serialize.
            indent: JSON indentation (None for compact).

        Returns:
            JSON string representation.
        """
        data = self.to_dict(exc)
        return json.dumps(data, default=str, indent=indent, **kwargs)

    def to_log_dict(self, exc: SentinelException) -> dict[str, Any]:
        """Serialize for structured logging.

        Optimized for log output — includes all fields
        for debugging and auditing.

        Args:
            exc: The exception to serialize.

        Returns:
            Dictionary optimized for log output.
        """
        result = self.to_dict(exc)
        result["error"]["log_level"] = exc.log_level
        result["error"]["type"] = type(exc).__name__
        return result

    def to_compact_dict(self, exc: SentinelException) -> dict[str, Any]:
        """Serialize to a compact dictionary.

        Minimal representation for bandwidth-constrained
        scenarios (e.g., distributed tracing).

        Args:
            exc: The exception to serialize.

        Returns:
            Compact dictionary representation.
        """
        return {
            "code": exc.error_code,
            "message": exc.message,
            "severity": exc.severity,
            "category": exc.category,
            "retryable": exc.retryable,
            "correlation_id": exc.correlation_id,
        }

    def to_api_response(
        self,
        exc: SentinelException,
        include_details: bool = False,
    ) -> dict[str, Any]:
        """Serialize for API responses.

        Produces a clean response suitable for HTTP APIs.
        Technical details are excluded by default for security.

        Args:
            exc: The exception to serialize.
            include_details: Whether to include technical details.

        Returns:
            API response dictionary.
        """
        result: dict[str, Any] = {
            "error": {
                "code": exc.error_code,
                "message": exc.user_message,
                "severity": exc.severity,
            },
            "correlation_id": exc.correlation_id,
        }

        if include_details:
            result["error"]["details"] = exc.message
            if exc.technical_details:
                result["error"]["technical_details"] = exc.technical_details

        return result


# ── Validation Exception Serialization ───────────────────

class ValidationExceptionSerializer(ExceptionSerializer):
    """Specialized serializer for validation exceptions.

    Includes field-level error details in the output.
    """

    def to_dict(
        self,
        exc: SentinelException,
        include_context: bool = True,
        include_metadata: bool = True,
        include_cause: bool = True,
    ) -> dict[str, Any]:
        """Serialize with field errors."""
        result = super().to_dict(exc, include_context, include_metadata, include_cause)

        if hasattr(exc, "errors") and exc.errors:
            result["errors"] = [
                {
                    "field": e.field,
                    "message": e.message,
                    "code": e.code,
                }
                for e in exc.errors
            ]

        return result


# ── Module-level convenience ──────────────────────────────

_default_serializer: ExceptionSerializer | None = None
_validation_serializer: ValidationExceptionSerializer | None = None


def get_serializer() -> ExceptionSerializer:
    """Get the default exception serializer."""
    global _default_serializer  # noqa: PLW0603
    if _default_serializer is None:
        _default_serializer = ExceptionSerializer()
    return _default_serializer


def get_validation_serializer() -> ValidationExceptionSerializer:
    """Get the validation exception serializer."""
    global _validation_serializer  # noqa: PLW0603
    if _validation_serializer is None:
        _validation_serializer = ValidationExceptionSerializer()
    return _validation_serializer


def serialize_exception(
    exc: SentinelException,
    format: str = "dict",
    **kwargs: Any,
) -> Any:
    """Serialize an exception to the specified format.

    Args:
        exc: The exception to serialize.
        format: Output format ("dict", "json", "log", "compact", "api").

    Returns:
        Serialized exception.
    """
    serializer = get_serializer()

    if format == "dict":
        return serializer.to_dict(exc, **kwargs)
    if format == "json":
        return serializer.to_json(exc, **kwargs)
    if format == "log":
        return serializer.to_log_dict(exc, **kwargs)
    if format == "compact":
        return serializer.to_compact_dict(exc, **kwargs)
    if format == "api":
        return serializer.to_api_response(exc, **kwargs)
    raise ValueError(f"Unknown format: {format}")
