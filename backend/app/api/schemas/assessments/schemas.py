"""Assessment Schemas for Sentinel SIEM.

Request and response DTOs for assessments.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field

from app.api.schemas.common.pagination import PaginationMeta


class AssessmentSummary(BaseModel):
    """Assessment summary for lists."""

    id: str = Field(description="Assessment ID")
    name: str = Field(description="Assessment name")
    assessment_type: str = Field(description="Assessment type")
    status: str = Field(description="Assessment status")
    organization_id: str = Field(description="Organization ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")
    started_at: datetime | None = Field(default=None, description="Start timestamp")
    completed_at: datetime | None = Field(default=None, description="Completion timestamp")

    model_config = {"from_attributes": True}


class AssessmentResponse(BaseModel):
    """Assessment detail response."""

    id: str = Field(description="Assessment ID")
    name: str = Field(description="Assessment name")
    description: str | None = Field(default=None, description="Description")
    assessment_type: str = Field(description="Assessment type")
    status: str = Field(description="Assessment status")
    organization_id: str = Field(description="Organization ID")
    target_assets: list[str] = Field(default_factory=list, description="Target asset IDs")
    config: dict[str, Any] = Field(default_factory=dict, description="Assessment configuration")
    results_summary: dict[str, Any] | None = Field(default=None, description="Results summary")
    created_by: str | None = Field(default=None, description="Creator user ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")
    started_at: datetime | None = Field(default=None, description="Start timestamp")
    completed_at: datetime | None = Field(default=None, description="Completion timestamp")

    model_config = {"from_attributes": True}


class AssessmentListResponse(BaseModel):
    """Assessment list response."""

    items: list[AssessmentSummary] = Field(description="List of assessments")
    pagination: PaginationMeta = Field(description="Pagination metadata")


class AssessmentCreateRequest(BaseModel):
    """Assessment create request."""

    name: str = Field(description="Assessment name", max_length=255)
    description: str | None = Field(default=None, description="Description")
    assessment_type: str = Field(description="Assessment type")
    organization_id: str = Field(description="Organization ID")
    target_assets: list[str] = Field(default_factory=list, description="Target asset IDs")
    config: dict[str, Any] = Field(default_factory=dict, description="Assessment configuration")

    model_config = {"json_schema_extra": {"example": {
        "name": "Quarterly Security Scan",
        "description": "Q4 2024 security assessment",
        "assessment_type": "vulnerability_scan",
        "organization_id": "org-123",
        "target_assets": ["asset-1", "asset-2"],
        "config": {"scan_depth": "deep", "timeout": 3600},
    }}}


class AssessmentUpdateRequest(BaseModel):
    """Assessment update request."""

    name: str | None = Field(default=None, description="Assessment name", max_length=255)
    description: str | None = Field(default=None, description="Description")
    status: str | None = Field(default=None, description="Assessment status")
    target_assets: list[str] | None = Field(default=None, description="Target asset IDs")
    config: dict[str, Any] | None = Field(default=None, description="Assessment configuration")
