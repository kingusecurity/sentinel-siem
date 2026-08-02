"""API Exception Handling for Sentinel SIEM.

Maps domain exceptions to RFC 7807 Problem Details responses.
"""

from __future__ import annotations

import logging
import traceback
from typing import Any
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import ORJSONResponse

from app.api.constants import API_VERSION

logger = logging.getLogger(__name__)


class APIException(Exception):
    """Base API exception."""

    def __init__(
        self,
        status_code: int = 500,
        title: str = "Internal Server Error",
        detail: str = "An unexpected error occurred",
        type: str = "about:blank",
        instance: str | None = None,
        extensions: dict[str, Any] | None = None,
    ) -> None:
        """Initialize the exception.

        Args:
            status_code: HTTP status code.
            title: Error title.
            detail: Error detail message.
            type: Error type URI.
            instance: Error instance URI.
            extensions: Additional error data.
        """
        self.status_code = status_code
        self.title = title
        self.detail = detail
        self.type = type
        self.instance = instance
        self.extensions = extensions or {}
        super().__init__(detail)


class ValidationException(APIException):
    """Validation error exception."""

    def __init__(
        self,
        detail: str = "Validation failed",
        errors: list[dict[str, Any]] | None = None,
    ) -> None:
        """Initialize the exception.

        Args:
            detail: Error detail message.
            errors: List of validation errors.
        """
        super().__init__(
            status_code=422,
            title="Validation Error",
            detail=detail,
            type="https://api.sentinel-siem.com/errors/validation",
            extensions={"errors": errors or []},
        )


class NotFoundException(APIException):
    """Resource not found exception."""

    def __init__(
        self,
        resource: str = "Resource",
        resource_id: str | None = None,
    ) -> None:
        """Initialize the exception.

        Args:
            resource: Resource type name.
            resource_id: Resource identifier.
        """
        detail = f"{resource} not found"
        if resource_id:
            detail = f"{resource} with id '{resource_id}' not found"

        super().__init__(
            status_code=404,
            title="Not Found",
            detail=detail,
            type="https://api.sentinel-siem.com/errors/not-found",
        )


class ConflictException(APIException):
    """Resource conflict exception."""

    def __init__(
        self,
        detail: str = "Resource already exists",
    ) -> None:
        """Initialize the exception.

        Args:
            detail: Error detail message.
        """
        super().__init__(
            status_code=409,
            title="Conflict",
            detail=detail,
            type="https://api.sentinel-siem.com/errors/conflict",
        )


class ForbiddenException(APIException):
    """Forbidden exception."""

    def __init__(
        self,
        detail: str = "Access denied",
    ) -> None:
        """Initialize the exception.

        Args:
            detail: Error detail message.
        """
        super().__init__(
            status_code=403,
            title="Forbidden",
            detail=detail,
            type="https://api.sentinel-siem.com/errors/forbidden",
        )


class UnauthorizedException(APIException):
    """Unauthorized exception."""

    def __init__(
        self,
        detail: str = "Authentication required",
    ) -> None:
        """Initialize the exception.

        Args:
            detail: Error detail message.
        """
        super().__init__(
            status_code=401,
            title="Unauthorized",
            detail=detail,
            type="https://api.sentinel-siem.com/errors/unauthorized",
        )


class RateLimitException(APIException):
    """Rate limit exceeded exception."""

    def __init__(
        self,
        retry_after: int = 60,
    ) -> None:
        """Initialize the exception.

        Args:
            retry_after: Seconds until rate limit resets.
        """
        super().__init__(
            status_code=429,
            title="Rate Limit Exceeded",
            detail=f"Rate limit exceeded. Retry after {retry_after} seconds.",
            type="https://api.sentinel-siem.com/errors/rate-limit",
            extensions={"retry_after": retry_after},
        )


class ServiceUnavailableException(APIException):
    """Service unavailable exception."""

    def __init__(
        self,
        detail: str = "Service temporarily unavailable",
    ) -> None:
        """Initialize the exception.

        Args:
            detail: Error detail message.
        """
        super().__init__(
            status_code=503,
            title="Service Unavailable",
            detail=detail,
            type="https://api.sentinel-siem.com/errors/service-unavailable",
        )


def _build_problem_response(
    request: Request,
    exception: APIException,
) -> ORJSONResponse:
    """Build RFC 7807 Problem Details response.

    Args:
        request: The FastAPI request.
        exception: The API exception.

    Returns:
        ORJSON response with problem details.
    """
    request_id = getattr(request.state, "request_id", None)
    correlation_id = getattr(request.state, "correlation_id", None)

    problem = {
        "type": exception.type,
        "title": exception.title,
        "status": exception.status_code,
        "detail": exception.detail,
        "instance": exception.instance or str(request.url),
        "extensions": exception.extensions,
        "meta": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "version": API_VERSION,
            "request_id": request_id,
            "correlation_id": correlation_id,
        },
    }

    return ORJSONResponse(
        status_code=exception.status_code,
        content=problem,
    )


def _build_validation_error_response(
    request: Request,
    exception: Exception,
) -> ORJSONResponse:
    """Build validation error response from Pydantic errors.

    Args:
        request: The FastAPI request.
        exception: The validation exception.

    Returns:
        ORJSON response with validation errors.
    """
    errors = []
    if hasattr(exception, "errors"):
        for error in exception.errors():
            errors.append({
                "field": ".".join(str(loc) for loc in error.get("loc", [])),
                "message": error.get("msg", ""),
                "type": error.get("type", ""),
            })

    validation_exception = ValidationException(
        detail="Request validation failed",
        errors=errors,
    )

    return _build_problem_response(request, validation_exception)


def _build_generic_error_response(
    request: Request,
    exception: Exception,
) -> ORJSONResponse:
    """Build generic error response for unhandled exceptions.

    Args:
        request: The FastAPI request.
        exception: The unhandled exception.

    Returns:
        ORJSON response with generic error.
    """
    logger.error(f"Unhandled exception: {exception}", exc_info=True)

    request_id = getattr(request.state, "request_id", None)
    correlation_id = getattr(request.state, "correlation_id", None)

    problem = {
        "type": "https://api.sentinel-siem.com/errors/internal",
        "title": "Internal Server Error",
        "status": 500,
        "detail": "An unexpected error occurred",
        "instance": str(request.url),
        "meta": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "version": API_VERSION,
            "request_id": request_id,
            "correlation_id": correlation_id,
        },
    }

    # Include error details in development
    import os
    if os.getenv("ENVIRONMENT") == "development":
        problem["extensions"] = {
            "error": str(exception),
            "type": type(exception).__name__,
            "traceback": traceback.format_exc(),
        }

    return ORJSONResponse(status_code=500, content=problem)


def register_exception_handlers(app: FastAPI) -> None:
    """Register exception handlers on the FastAPI app.

    Args:
        app: FastAPI application instance.
    """
    from pydantic import ValidationError

    @app.exception_handler(APIException)
    async def api_exception_handler(request: Request, exc: APIException) -> ORJSONResponse:
        """Handle API exceptions."""
        return _build_problem_response(request, exc)

    @app.exception_handler(ValidationError)
    async def validation_exception_handler(request: Request, exc: ValidationError) -> ORJSONResponse:
        """Handle Pydantic validation errors."""
        return _build_validation_error_response(request, exc)

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> ORJSONResponse:
        """Handle unhandled exceptions."""
        return _build_generic_error_response(request, exc)

    logger.info("Exception handlers registered")
