"""Common Error Schemas for Sentinel SIEM.

RFC 7807 Problem Details and error models.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    """Error detail model."""

    code: str = Field(
        description="Error code",
    )
    message: str = Field(
        description="Error message",
    )
    field: str | None = Field(
        default=None,
        description="Field that caused the error",
    )
    details: dict[str, Any] | None = Field(
        default=None,
        description="Additional error details",
    )


class ValidationErrorDetail(BaseModel):
    """Validation error detail model."""

    field: str = Field(
        description="Field path that failed validation",
    )
    message: str = Field(
        description="Validation error message",
    )
    type: str = Field(
        description="Error type (e.g., required, invalid_type)",
    )
    input_value: Any | None = Field(
        default=None,
        description="The input value that failed validation",
    )


class ProblemDetails(BaseModel):
    """RFC 7807 Problem Details response.

    See: https://datatracker.ietf.org/doc/html/rfc7807
    """

    type: str = Field(
        default="about:blank",
        description="URI reference identifying the problem type",
    )
    title: str = Field(
        description="Short human-readable summary of the problem",
    )
    status: int = Field(
        description="HTTP status code",
    )
    detail: str = Field(
        description="Human-readable explanation specific to this occurrence",
    )
    instance: str | None = Field(
        default=None,
        description="URI reference identifying the specific occurrence",
    )
    extensions: dict[str, Any] | None = Field(
        default=None,
        description="Additional members with problem details",
    )


class ErrorResponse(BaseModel):
    """Error response wrapper."""

    success: bool = Field(
        default=False,
        description="Always false for errors",
    )
    error: ProblemDetails = Field(
        description="Problem details",
    )
    errors: list[ErrorDetail] = Field(
        default_factory=list,
        description="Detailed error list",
    )


class ValidationErrorResponse(BaseModel):
    """Validation error response."""

    success: bool = Field(
        default=False,
        description="Always false for errors",
    )
    error: ProblemDetails = Field(
        description="Problem details",
    )
    errors: list[ValidationErrorDetail] = Field(
        default_factory=list,
        description="Validation error details",
    )
