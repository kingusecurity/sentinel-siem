"""API Sorting for Sentinel SIEM.

Query parameter sorting support.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator


class SortParams(BaseModel):
    """Sorting query parameters."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by",
        max_length=100,
    )
    sort_order: str = Field(
        default="asc",
        description="Sort order: asc or desc",
    )

    @field_validator("sort_order")
    @classmethod
    def validate_sort_order(cls, v: str) -> str:
        """Validate sort order value."""
        if v.lower() not in ("asc", "desc"):
            raise ValueError("sort_order must be 'asc' or 'desc'")
        return v.lower()

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field name.

        Prevents SQL injection by only allowing alphanumeric and underscores.
        """
        if v is None:
            return v
        if not v.replace("_", "").isalnum():
            raise ValueError("sort_by must contain only alphanumeric characters and underscores")
        return v


class AssessmentSort(SortParams):
    """Assessment-specific sorting."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by: created_at, updated_at, name, status, severity",
    )

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field."""
        if v is None:
            return v
        allowed_fields = [
            "created_at", "updated_at", "name", "status",
            "severity", "started_at", "completed_at",
        ]
        if v not in allowed_fields:
            raise ValueError(f"sort_by must be one of: {allowed_fields}")
        return v


class AssetSort(SortParams):
    """Asset-specific sorting."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by: created_at, updated_at, hostname, ip_address, asset_type",
    )

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field."""
        if v is None:
            return v
        allowed_fields = [
            "created_at", "updated_at", "hostname", "ip_address",
            "asset_type", "status", "last_seen",
        ]
        if v not in allowed_fields:
            raise ValueError(f"sort_by must be one of: {allowed_fields}")
        return v


class FindingSort(SortParams):
    """Finding-specific sorting."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by: created_at, updated_at, severity, status, cvss_score",
    )

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field."""
        if v is None:
            return v
        allowed_fields = [
            "created_at", "updated_at", "severity", "status",
            "cvss_score", "title", "first_seen", "last_seen",
        ]
        if v not in allowed_fields:
            raise ValueError(f"sort_by must be one of: {allowed_fields}")
        return v


class ReportSort(SortParams):
    """Report-specific sorting."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by: created_at, updated_at, title, report_type, format",
    )

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field."""
        if v is None:
            return v
        allowed_fields = [
            "created_at", "updated_at", "title", "report_type",
            "format", "status",
        ]
        if v not in allowed_fields:
            raise ValueError(f"sort_by must be one of: {allowed_fields}")
        return v


class PluginSort(SortParams):
    """Plugin-specific sorting."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by: name, plugin_type, version, created_at",
    )

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field."""
        if v is None:
            return v
        allowed_fields = [
            "name", "plugin_type", "version", "created_at", "updated_at",
        ]
        if v not in allowed_fields:
            raise ValueError(f"sort_by must be one of: {allowed_fields}")
        return v


class OrganizationSort(SortParams):
    """Organization-specific sorting."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by: name, created_at, updated_at",
    )

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field."""
        if v is None:
            return v
        allowed_fields = ["name", "created_at", "updated_at"]
        if v not in allowed_fields:
            raise ValueError(f"sort_by must be one of: {allowed_fields}")
        return v


class UserSort(SortParams):
    """User-specific sorting."""

    sort_by: str | None = Field(
        default=None,
        description="Field to sort by: email, full_name, role, created_at",
    )

    @field_validator("sort_by")
    @classmethod
    def validate_sort_by(cls, v: str | None) -> str | None:
        """Validate sort_by field."""
        if v is None:
            return v
        allowed_fields = [
            "email", "full_name", "role", "created_at", "updated_at",
        ]
        if v not in allowed_fields:
            raise ValueError(f"sort_by must be one of: {allowed_fields}")
        return v


def build_sort_tuple(sort_obj: SortParams) -> tuple[str, str] | None:
    """Convert sort model to tuple for repository queries.

    Args:
        sort_obj: Pydantic sort model.

    Returns:
        Tuple of (field, order) or None if no sorting specified.
    """
    if sort_obj.sort_by is None:
        return None
    return (sort_obj.sort_by, sort_obj.sort_order)
