"""Common Response Schemas for Sentinel SIEM.

Standardized response envelope models.
"""

from __future__ import annotations

from typing import Any, Generic, TypeVar
from datetime import datetime, timezone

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
