"""Application exceptions for Sentinel SIEM.

Exceptions representing application-level errors that occur
during use case execution, service orchestration, and
cross-cutting concerns. These are raised by application
services and represent operational failures.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.constants import Category, Severity


class ApplicationException(SentinelException):
    """Base class for all application exceptions.

    Application exceptions represent failures in application
    services, use case execution, and orchestration logic.
    """

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        user_message: str | None = None,
        severity: str = Severity.MEDIUM,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=severity,
            category=Category.APPLICATION,
            context=context,
            cause=cause,
            **kwargs,
        )


# ── Service Exceptions ───────────────────────────────────

class ServiceUnavailableError(ApplicationException):
    """Raised when a required service is unavailable."""

    def __init__(
        self,
        service_name: str,
        *,
        reason: str = "",
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._service_name = service_name
        message = f"Service '{service_name}' is unavailable"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code="APP-001",
            user_message="The service is temporarily unavailable. Please try again later.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=True,
            http_status=503,
            **kwargs,
        )

    @property
    def service_name(self) -> str:
        return self._service_name


class ServiceTimeoutError(ApplicationException):
    """Raised when a service operation times out."""

    def __init__(
        self,
        service_name: str,
        operation: str = "",
        timeout_seconds: float | None = None,
        *,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._service_name = service_name
        self._operation = operation
        self._timeout_seconds = timeout_seconds
        message = f"Service '{service_name}' timed out"
        if operation:
            message += f" during '{operation}'"
        if timeout_seconds:
            message += f" after {timeout_seconds}s"
        super().__init__(
            message,
            error_code="APP-002",
            user_message="The operation took too long. Please try again.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=True,
            http_status=504,
            **kwargs,
        )

    @property
    def service_name(self) -> str:
        return self._service_name

    @property
    def operation(self) -> str:
        return self._operation

    @property
    def timeout_seconds(self) -> float | None:
        return self._timeout_seconds


class OperationFailedError(ApplicationException):
    """Raised when an application operation fails."""

    def __init__(
        self,
        operation: str,
        reason: str = "",
        *,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._operation = operation
        message = f"Operation '{operation}' failed"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code=error_code or "APP-003",
            user_message=user_message or "The operation failed. Please try again.",
            severity=Severity.MEDIUM,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def operation(self) -> str:
        return self._operation


class DependencyError(ApplicationException):
    """Raised when a required dependency is missing or fails."""

    def __init__(
        self,
        dependency: str,
        reason: str = "",
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._dependency = dependency
        message = f"Dependency '{dependency}' failed"
        if reason:
            message += f": {reason}"
        super().__init__(
            message,
            error_code="APP-004",
            user_message=user_message or "A required component is unavailable.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=False,
            http_status=500,
            **kwargs,
        )

    @property
    def dependency(self) -> str:
        return self._dependency


class ConcurrencyError(ApplicationException):
    """Raised when a concurrency conflict is detected."""

    def __init__(
        self,
        resource: str,
        expected_version: int | str | None = None,
        actual_version: int | str | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._resource = resource
        self._expected_version = expected_version
        self._actual_version = actual_version
        message = f"Concurrency conflict on '{resource}'"
        if expected_version is not None:
            message += f" (expected v{expected_version}, got v{actual_version})"
        super().__init__(
            message,
            error_code="APP-005",
            user_message=user_message or "The resource was modified by another user. Please refresh and try again.",
            severity=Severity.MEDIUM,
            context=context,
            retryable=False,
            http_status=409,
            **kwargs,
        )

    @property
    def resource(self) -> str:
        return self._resource

    @property
    def expected_version(self) -> int | str | None:
        return self._expected_version

    @property
    def actual_version(self) -> int | str | None:
        return self._actual_version


class RateLimitExceededError(ApplicationException):
    """Raised when a rate limit is exceeded."""

    def __init__(
        self,
        limit: str,
        retry_after: int | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._limit = limit
        self._retry_after = retry_after
        message = f"Rate limit exceeded: {limit}"
        if retry_after:
            message += f" (retry after {retry_after}s)"
        super().__init__(
            message,
            error_code="APP-006",
            user_message=user_message or "Too many requests. Please try again later.",
            severity=Severity.MEDIUM,
            context=context,
            retryable=True,
            http_status=429,
            **kwargs,
        )

    @property
    def limit(self) -> str:
        return self._limit

    @property
    def retry_after(self) -> int | None:
        return self._retry_after

    def to_dict(self) -> dict[str, Any]:
        result = super().to_dict()
        if self._retry_after:
            result["error"]["retry_after"] = self._retry_after
        return result


class ExternalServiceError(ApplicationException):
    """Raised when an external service call fails."""

    def __init__(
        self,
        service_name: str,
        operation: str = "",
        status_code: int | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._service_name = service_name
        self._operation = operation
        self._status_code = status_code
        message = f"External service '{service_name}' error"
        if operation:
            message += f" during '{operation}'"
        if status_code:
            message += f" (HTTP {status_code})"
        super().__init__(
            message,
            error_code="APP-007",
            user_message=user_message or "An external service is unavailable. Please try again later.",
            severity=Severity.HIGH,
            context=context,
            cause=cause,
            retryable=True,
            http_status=502,
            **kwargs,
        )

    @property
    def service_name(self) -> str:
        return self._service_name

    @property
    def status_code(self) -> int | None:
        return self._status_code
