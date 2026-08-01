"""RFC 7807 Problem Details for Sentinel SIEM.

Implements the Problem Details for HTTP APIs specification
(RFC 7807) as data models. No FastAPI integration — only
models and serializers.

Reference: https://datatracker.ietf.org/doc/html/rfc7807

Usage:
    from app.core.exceptions.problem_details import (
        ProblemDetails,
        ValidationProblemDetails,
        ErrorResponse,
    )

    # Create a problem details response
    problem = ProblemDetails(
        status=404,
        title="Not Found",
        detail="The resource was not found.",
        instance="/api/v1/users/123",
    )

    # Serialize to dict
    data = problem.to_dict()
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions.base import SentinelException


@dataclass(frozen=True)
class ProblemDetails:
    """RFC 7807 Problem Details for HTTP APIs.

    A simple, immutable data model for HTTP API error responses
    following the RFC 7807 specification.

    Attributes:
        type: URI reference identifying the problem type.
        title: Short, human-readable summary.
        status: HTTP status code.
        detail: Human-readable explanation specific to this occurrence.
        instance: URI reference identifying the specific occurrence.
        extensions: Additional members (custom fields).
    """

    type: str = "about:blank"
    title: str = ""
    status: int = 500
    detail: str = ""
    instance: str = ""
    extensions: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary.

        Only includes non-empty fields per RFC 7807 recommendations.

        Returns:
            Dictionary representation.
        """
        result: dict[str, Any] = {
            "type": self.type,
            "status": self.status,
        }

        if self.title:
            result["title"] = self.title
        if self.detail:
            result["detail"] = self.detail
        if self.instance:
            result["instance"] = self.instance
        if self.extensions:
            result.update(self.extensions)

        return result

    def to_json(self, indent: int | None = None) -> str:
        """Serialize to JSON string.

        Args:
            indent: JSON indentation.

        Returns:
            JSON string.
        """
        import json
        return json.dumps(self.to_dict(), default=str, indent=indent)

    @classmethod
    def from_exception(cls, exc: SentinelException) -> ProblemDetails:
        """Create ProblemDetails from a SentinelException.

        Args:
            exc: The enterprise exception.

        Returns:
            ProblemDetails instance.
        """
        # Build type URI from error code
        error_type = "about:blank"
        if exc.error_code:
            parts = exc.error_code.split("-")
            if len(parts) == 2:
                error_type = f"/errors/{parts[0].lower()}/{parts[1]}"

        return cls(
            type=error_type,
            title=exc.user_message or exc.message,
            status=exc.http_status,
            detail=exc.message,
            instance=exc.correlation_id,
            extensions={
                "severity": exc.severity,
                "category": exc.category,
                "retryable": exc.retryable,
                "correlation_id": exc.correlation_id,
            },
        )


@dataclass(frozen=True)
class ValidationProblemDetails(ProblemDetails):
    """RFC 7807 Problem Details with validation errors.

    Extends ProblemDetails with an `errors` array for
    field-level validation details.

    Attributes:
        errors: List of field validation errors.
    """

    errors: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Set default values."""
        # Override parent defaults
        object.__setattr__(self, "type", self.type or "/errors/validation")
        object.__setattr__(self, "title", self.title or "Validation Error")
        object.__setattr__(self, "status", self.status or 422)

    def to_dict(self) -> dict[str, Any]:
        """Serialize with errors array."""
        result = super().to_dict()
        if self.errors:
            result["errors"] = self.errors
        return result

    @classmethod
    def from_exception(cls, exc: SentinelException) -> ValidationProblemDetails:
        """Create ValidationProblemDetails from a validation exception."""
        errors: list[dict[str, str]] = []
        if hasattr(exc, "errors") and exc.errors:
            errors = [
                {
                    "field": e.field,
                    "message": e.message,
                    "code": e.code,
                }
                for e in exc.errors
            ]

        return cls(
            type="/errors/validation",
            title="Validation Error",
            status=422,
            detail=f"Validation failed with {len(errors)} error(s)",
            instance=exc.correlation_id,
            extensions={
                "severity": exc.severity,
                "category": exc.category,
                "retryable": exc.retryable,
                "correlation_id": exc.correlation_id,
            },
            errors=errors,
        )


@dataclass(frozen=True)
class ErrorResponse:
    """Generic error response for HTTP APIs.

    A flexible error response model that wraps ProblemDetails
    with additional platform-specific fields.

    Attributes:
        success: Always False for error responses.
        error: The ProblemDetails object.
        request_id: The request identifier.
        timestamp: ISO 8601 timestamp.
    """

    success: bool = False
    error: ProblemDetails = field(default_factory=ProblemDetails)
    request_id: str = ""
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize to dictionary."""
        result: dict[str, Any] = {
            "success": self.success,
            "error": self.error.to_dict(),
        }
        if self.request_id:
            result["request_id"] = self.request_id
        if self.timestamp:
            result["timestamp"] = self.timestamp
        return result

    def to_json(self, indent: int | None = None) -> str:
        """Serialize to JSON string."""
        import json
        return json.dumps(self.to_dict(), default=str, indent=indent)

    @classmethod
    def from_exception(cls, exc: SentinelException) -> ErrorResponse:
        """Create ErrorResponse from a SentinelException.

        Uses ValidationProblemDetails for validation exceptions.

        Args:
            exc: The enterprise exception.

        Returns:
            ErrorResponse instance.
        """
        from app.core.exceptions.validation import ValidationException

        if isinstance(exc, ValidationException):
            problem = ValidationProblemDetails.from_exception(exc)
        else:
            problem = ProblemDetails.from_exception(exc)

        return cls(
            success=False,
            error=problem,
            request_id=exc.context.request_id or "",
            timestamp=exc.timestamp.isoformat(),
        )


# ── Factory Function ─────────────────────────────────────

def create_problem_response(
    exc: SentinelException,
) -> dict[str, Any]:
    """Create a complete problem response from an exception.

    This is the primary factory function for creating
    RFC 7807 compliant responses.

    Args:
        exc: The enterprise exception.

    Returns:
        Dictionary suitable for HTTP response body.
    """
    response = ErrorResponse.from_exception(exc)
    return response.to_dict()
