"""Report Schemas for Sentinel SIEM.

Request and response DTOs for reports.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field

from app.api.schemas.common.pagination import PaginationMeta


class ReportSummary(BaseModel):
    """Report summary for lists."""

    id: str = Field(description="Report ID")
    title: str = Field(description="Report title")
    report_type: str = Field(description="Report type")
    format: str = Field(description="Report format")
    status: str = Field(description="Report status")
    organization_id: str = Field(description="Organization ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class ReportResponse(BaseModel):
    """Report detail response."""

    id: str = Field(description="Report ID")
    title: str = Field(description="Report title")
    description: str | None = Field(default=None, description="Description")
    report_type: str = Field(description="Report type")
    format: str = Field(description="Report format")
    status: str = Field(description="Report status")
    organization_id: str = Field(description="Organization ID")
    assessment_ids: list[str] = Field(default_factory=list, description="Assessment IDs")
    file_path: str | None = Field(default=None, description="File path")
    file_size: int | None = Field(default=None, description="File size in bytes")
    config: dict[str, Any] = Field(default_factory=dict, description="Report configuration")
    created_by: str | None = Field(default=None, description="Creator user ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")
    generated_at: datetime | None = Field(default=None, description="Generation timestamp")

    model_config = {"from_attributes": True}


class ReportListResponse(BaseModel):
    """Report list response."""

    items: list[ReportSummary] = Field(description="List of reports")
    pagination: PaginationMeta = Field(description="Pagination metadata")


class ReportCreateRequest(BaseModel):
    """Report create request."""

    title: str = Field(description="Report title", max_length=255)
    description: str | None = Field(default=None, description="Description")
    report_type: str = Field(description="Report type")
    format: str = Field(default="pdf", description="Report format")
    organization_id: str = Field(description="Organization ID")
    assessment_ids: list[str] = Field(default_factory=list, description="Assessment IDs")
    config: dict[str, Any] = Field(default_factory=dict, description="Report configuration")

    model_config = {"json_schema_extra": {"example": {
        "title": "Q4 2024 Security Assessment Report",
        "description": "Quarterly security assessment report",
        "report_type": "assessment",
        "format": "pdf",
        "organization_id": "org-123",
        "assessment_ids": ["assessment-1", "assessment-2"],
        "config": {"include_executive_summary": True, "include_recommendations": True},
    }}}
