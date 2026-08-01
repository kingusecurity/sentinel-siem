"""API exceptions for Sentinel SIEM.

Exceptions representing API-level errors. These are raised by
API handlers and represent HTTP-specific error conditions.
"""

from __future__ import annotations

from typing import Any

from app.core.exceptions.base import ErrorContext, SentinelException
from app.core.exceptions.codes import APIErrors
from app.core.exceptions.constants import Category, Severity


class APIException(SentinelException):
    """Base class for all API exceptions."""

    def __init__(
        self,
        message: str,
        *,
        path: str | None = None,
        method: str | None = None,
        error_code: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        self._path = path
        self._method = method
        super().__init__(
            message,
            error_code=error_code,
            user_message=user_message,
            severity=Severity.MEDIUM,
            category=Category.API,
            context=context,
            cause=cause,
            **kwargs,
        )

    @property
    def path(self) -> str | None:
        return self._path

    @property
    def method(self) -> str | None:
        return self._method


class ResourceNotFoundError(APIException):
    """Raised when a requested resource is not found."""

    def __init__(
        self,
        resource_type: str,
        resource_id: str | None = None,
        *,
        path: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._resource_type = resource_type
        self._resource_id = resource_id
        message = f"{resource_type} not found"
        if resource_id:
            message += f": {resource_id}"
        super().__init__(
            message,
            path=path,
            error_code=APIErrors.NOT_FOUND.code,
            user_message=user_message or f"The {resource_type.lower()} was not found.",
            severity=Severity.LOW,
            context=context,
            http_status=404,
            **kwargs,
        )

    @property
    def resource_type(self) -> str:
        return self._resource_type

    @property
    def resource_id(self) -> str | None:
        return self._resource_id


class MethodNotAllowedError(APIException):
    """Raised when an HTTP method is not allowed."""

    def __init__(
        self,
        method: str,
        path: str,
        allowed_methods: list[str] | None = None,
        *,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._allowed_methods = allowed_methods or []
        super().__init__(
            f"Method '{method}' not allowed for '{path}'",
            path=path,
            method=method,
            error_code=APIErrors.METHOD_NOT_ALLOWED.code,
            user_message=user_message or f"The {method} method is not supported.",
            context=context,
            http_status=405,
            **kwargs,
        )

    @property
    def allowed_methods(self) -> list[str]:
        return list(self._allowed_methods)

    def to_dict(self) -> dict[str, Any]:
        result = super().to_dict()
        if self._allowed_methods:
            result["error"]["allowed_methods"] = self._allowed_methods
        return result


class RateLimitError(APIException):
    """Raised when an API rate limit is exceeded."""

    def __init__(
        self,
        limit: str,
        retry_after: int | None = None,
        *,
        path: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._limit = limit
        self._retry_after = retry_after
        super().__init__(
            f"Rate limit exceeded: {limit}",
            path=path,
            error_code=APIErrors.RATE_LIMITED.code,
            user_message=user_message or "Too many requests. Please try again later.",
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


class PayloadTooLargeError(APIException):
    """Raised when a request payload is too large."""

    def __init__(
        self,
        max_size: str,
        actual_size: str = "",
        *,
        path: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._max_size = max_size
        self._actual_size = actual_size
        super().__init__(
            f"Payload too large (max: {max_size})",
            path=path,
            error_code=APIErrors.PAYLOAD_TOO_LARGE.code,
            user_message=user_message or f"The request payload exceeds the maximum size of {max_size}.",
            context=context,
            http_status=413,
            **kwargs,
        )

    @property
    def max_size(self) -> str:
        return self._max_size


class UnsupportedMediaTypeError(APIException):
    """Raised when a request content type is not supported."""

    def __init__(
        self,
        content_type: str,
        supported_types: list[str] | None = None,
        *,
        path: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        **kwargs: Any,
    ) -> None:
        self._content_type = content_type
        self._supported_types = supported_types or []
        super().__init__(
            f"Unsupported content type: {content_type}",
            path=path,
            error_code=APIErrors.UNSUPPORTED_MEDIA_TYPE.code,
            user_message=user_message or f"Content type '{content_type}' is not supported.",
            context=context,
            http_status=415,
            **kwargs,
        )

    @property
    def content_type(self) -> str:
        return self._content_type


class InternalAPIError(APIException):
    """Raised when an unexpected internal error occurs."""

    def __init__(
        self,
        message: str = "Internal server error",
        *,
        path: str | None = None,
        user_message: str | None = None,
        context: ErrorContext | None = None,
        cause: Exception | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            message,
            path=path,
            error_code=APIErrors.INTERNAL_ERROR.code,
            user_message=user_message or "An unexpected error occurred.",
            severity=Severity.CRITICAL,
            context=context,
            cause=cause,
            **kwargs,
        )
