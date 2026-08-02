"""Finding Schemas for Sentinel SIEM.

Request and response DTOs for findings.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field

from app.api.schemas.common.pagination import PaginationMeta


class FindingSummary(BaseModel):
    """Finding summary for lists."""

    id: str = Field(description="Finding ID")
    title: str = Field(description="Finding title")
    severity: str = Field(description="Severity level")
    status: str = Field(description="Finding status")
    finding_type: str = Field(description="Finding type")
    asset_id: str | None = Field(default=None, description="Asset ID")
    assessment_id: str | None = Field(default=None, description="Assessment ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class FindingResponse(BaseModel):
    """Finding detail response."""

    id: str = Field(description="Finding ID")
    title: str = Field(description="Finding title")
    description: str | None = Field(default=None, description="Description")
    severity: str = Field(description="Severity level")
    status: str = Field(description="Finding status")
    finding_type: str = Field(description="Finding type")
    asset_id: str | None = Field(default=None, description="Asset ID")
    assessment_id: str | None = Field(default=None, description="Assessment ID")
    plugin_id: str | None = Field(default=None, description="Plugin ID")
    cvss_score: float | None = Field(default=None, description="CVSS score")
    cvss_vector: str | None = Field(default=None, description="CVSS vector")
    cve_id: str | None = Field(default=None, description="CVE ID")
    cwe_id: str | None = Field(default=None, description="CWE ID")
    recommendation: str | None = Field(default=None, description="Remediation recommendation")
    evidence: list[dict[str, Any]] = Field(default_factory=list, description="Evidence items")
    references: list[str] = Field(default_factory=list, description="Reference URLs")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")
    first_seen: datetime | None = Field(default=None, description="First seen timestamp")
    last_seen: datetime | None = Field(default=None, description="Last seen timestamp")

    model_config = {"from_attributes": True}


class FindingListResponse(BaseModel):
    """Finding list response."""

    items: list[FindingSummary] = Field(description="List of findings")
    pagination: PaginationMeta = Field(description="Pagination metadata")


class FindingCreateRequest(BaseModel):
    """Finding create request."""

    title: str = Field(description="Finding title", max_length=500)
    description: str | None = Field(default=None, description="Description")
    severity: str = Field(description="Severity level")
    finding_type: str = Field(description="Finding type")
    asset_id: str | None = Field(default=None, description="Asset ID")
    assessment_id: str | None = Field(default=None, description="Assessment ID")
    plugin_id: str | None = Field(default=None, description="Plugin ID")
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0, description="CVSS score")
    cvss_vector: str | None = Field(default=None, description="CVSS vector")
    cve_id: str | None = Field(default=None, description="CVE ID")
    cwe_id: str | None = Field(default=None, description="CWE ID")
    recommendation: str | None = Field(default=None, description="Remediation recommendation")
    evidence: list[dict[str, Any]] = Field(default_factory=list, description="Evidence items")
    references: list[str] = Field(default_factory=list, description="Reference URLs")

    model_config = {"json_schema_extra": {"example": {
        "title": "SQL Injection Vulnerability",
        "description": "SQL injection found in login form",
        "severity": "critical",
        "finding_type": "vulnerability",
        "asset_id": "asset-123",
        "assessment_id": "assessment-456",
        "cvss_score": 9.8,
        "cve_id": "CVE-2024-1234",
        "cwe_id": "CWE-89",
        "recommendation": "Use parameterized queries",
    }}}


class FindingUpdateRequest(BaseModel):
    """Finding update request."""

    title: str | None = Field(default=None, description="Finding title", max_length=500)
    description: str | None = Field(default=None, description="Description")
    severity: str | None = Field(default=None, description="Severity level")
    status: str | None = Field(default=None, description="Finding status")
    recommendation: str | None = Field(default=None, description="Remediation recommendation")
    metadata: dict[str, Any] | None = Field(default=None, description="Additional metadata")
