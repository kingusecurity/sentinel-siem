"""API Filtering for Sentinel SIEM.

Query parameter filtering support.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field, field_validator


class DateRangeFilter(BaseModel):
    """Date range filter."""

    start_date: datetime | None = Field(
        default=None,
        description="Start date (ISO 8601)",
    )
    end_date: datetime | None = Field(
        default=None,
        description="End date (ISO 8601)",
    )

    @field_validator("end_date")
    @classmethod
    def validate_end_date(cls, v: datetime | None, info: Any) -> datetime | None:
        """Validate end_date is after start_date."""
        if v and "start_date" in info.data and info.data["start_date"]:
            if v < info.data["start_date"]:
                raise ValueError("end_date must be after start_date")
        return v


class SeverityFilter(BaseModel):
    """Severity filter."""

    severity: str | None = Field(
        default=None,
        description="Filter by severity level",
    )

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, v: str | None) -> str | None:
        """Validate severity value."""
        if v is None:
            return v
        valid_severities = ["critical", "high", "medium", "low", "info"]
        if v.lower() not in valid_severities:
            raise ValueError(f"Severity must be one of: {valid_severities}")
        return v.lower()


class StatusFilter(BaseModel):
    """Status filter."""

    status: str | None = Field(
        default=None,
        description="Filter by status",
    )


class SearchFilter(BaseModel):
    """Search filter."""

    search: str | None = Field(
        default=None,
        description="Full-text search query",
        max_length=200,
    )


class AssessmentFilter(DateRangeFilter, SeverityFilter, StatusFilter, SearchFilter):
    """Assessment-specific filters."""

    assessment_type: str | None = Field(
        default=None,
        description="Filter by assessment type",
    )
    organization_id: str | None = Field(
        default=None,
        description="Filter by organization ID",
    )


class AssetFilter(DateRangeFilter, StatusFilter, SearchFilter):
    """Asset-specific filters."""

    asset_type: str | None = Field(
        default=None,
        description="Filter by asset type",
    )
    organization_id: str | None = Field(
        default=None,
        description="Filter by organization ID",
    )
    ip_address: str | None = Field(
        default=None,
        description="Filter by IP address",
    )
    hostname: str | None = Field(
        default=None,
        description="Filter by hostname",
    )


class FindingFilter(DateRangeFilter, SeverityFilter, StatusFilter, SearchFilter):
    """Finding-specific filters."""

    finding_type: str | None = Field(
        default=None,
        description="Filter by finding type",
    )
    asset_id: str | None = Field(
        default=None,
        description="Filter by asset ID",
    )
    assessment_id: str | None = Field(
        default=None,
        description="Filter by assessment ID",
    )
    plugin_id: str | None = Field(
        default=None,
        description="Filter by plugin ID",
    )


class ReportFilter(DateRangeFilter, StatusFilter, SearchFilter):
    """Report-specific filters."""

    report_type: str | None = Field(
        default=None,
        description="Filter by report type",
    )
    format: str | None = Field(
        default=None,
        description="Filter by report format",
    )
    organization_id: str | None = Field(
        default=None,
        description="Filter by organization ID",
    )


class PluginFilter(SearchFilter):
    """Plugin-specific filters."""

    plugin_type: str | None = Field(
        default=None,
        description="Filter by plugin type",
    )
    is_enabled: bool | None = Field(
        default=None,
        description="Filter by enabled status",
    )


class OrganizationFilter(SearchFilter):
    """Organization-specific filters."""

    is_active: bool | None = Field(
        default=None,
        description="Filter by active status",
    )
    parent_id: str | None = Field(
        default=None,
        description="Filter by parent organization ID",
    )


class UserFilter(SearchFilter):
    """User-specific filters."""

    role: str | None = Field(
        default=None,
        description="Filter by user role",
    )
    is_active: bool | None = Field(
        default=None,
        description="Filter by active status",
    )
    organization_id: str | None = Field(
        default=None,
        description="Filter by organization ID",
    )


def build_filter_dict(filter_obj: BaseModel) -> dict[str, Any]:
    """Convert filter model to dictionary for repository queries.

    Args:
        filter_obj: Pydantic filter model.

    Returns:
        Dictionary of non-None filter values.
    """
    return {
        k: v
        for k, v in filter_obj.model_dump().items()
        if v is not None
    }
