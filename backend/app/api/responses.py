"""API Response Models for Sentinel SIEM.

Standardized response envelope and metadata.
"""

from __future__ import annotations

from typing import Any, Generic, TypeVar
from datetime import datetime, timezone
from dataclasses import dataclass, field

from pydantic import BaseModel, Field

from app.api.constants import API_VERSION

T = TypeVar("T")


class ResponseMeta(BaseModel):
    """Response metadata."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="Response timestamp in ISO 8601 format",
    )
    version: str = Field(
        default=API_VERSION,
        description="API version",
    )
    request_id: str | None = Field(
        default=None,
        description="Unique request identifier",
    )
    correlation_id: str | None = Field(
        default=None,
        description="Correlation ID for distributed tracing",
    )


class ResponseLinks(BaseModel):
    """Response pagination links."""

    self_url: str | None = Field(default=None, alias="self")
    first: str | None = None
    last: str | None = None
    next_url: str | None = Field(default=None, alias="next")
    prev: str | None = None

    model_config = {"populate_by_name": True}


class APIResponse(BaseModel, Generic[T]):
    """Standard API response envelope.

    All API responses follow this structure:
    {
        "success": true,
        "data": {},
        "errors": [],
        "meta": {
            "timestamp": "...",
            "version": "...",
            "request_id": "...",
            "correlation_id": "..."
        }
    }
    """

    success: bool = Field(
        default=True,
        description="Indicates if the request was successful",
    )
    data: T | None = Field(
        default=None,
        description="Response data",
    )
    errors: list[dict[str, Any]] = Field(
        default_factory=list,
        description="List of errors if any",
    )
    meta: ResponseMeta = Field(
        default_factory=ResponseMeta,
        description="Response metadata",
    )
    links: ResponseLinks | None = Field(
        default=None,
        description="Pagination links",
    )


class SuccessResponse(APIResponse[None]):
    """Success response without data."""

    def __init__(self, **kwargs: Any) -> None:
        """Initialize success response."""
        super().__init__(success=True, **kwargs)


class ErrorResponse(APIResponse[None]):
    """Error response."""

    def __init__(
        self,
        errors: list[dict[str, Any]],
        **kwargs: Any,
    ) -> None:
        """Initialize error response.

        Args:
            errors: List of error details.
        """
        super().__init__(success=False, errors=errors, **kwargs)


def create_success_response(
    data: Any = None,
    request_id: str | None = None,
    correlation_id: str | None = None,
    links: ResponseLinks | None = None,
) -> APIResponse:
    """Create a success response.

    Args:
        data: Response data.
        request_id: Request identifier.
        correlation_id: Correlation identifier.
        links: Pagination links.

    Returns:
        API response with success envelope.
    """
    meta = ResponseMeta(
        request_id=request_id,
        correlation_id=correlation_id,
    )

    return APIResponse(
        success=True,
        data=data,
        meta=meta,
        links=links,
    )


def create_error_response(
    errors: list[dict[str, Any]],
    request_id: str | None = None,
    correlation_id: str | None = None,
) -> APIResponse:
    """Create an error response.

    Args:
        errors: List of error details.
        request_id: Request identifier.
        correlation_id: Correlation identifier.

    Returns:
        API response with error envelope.
    """
    meta = ResponseMeta(
        request_id=request_id,
        correlation_id=correlation_id,
    )

    return APIResponse(
        success=False,
        errors=errors,
        meta=meta,
    )
