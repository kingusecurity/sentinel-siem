"""Organization Schemas for Sentinel SIEM.

Request and response DTOs for organizations.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field

from app.api.schemas.common.pagination import PaginationMeta


class OrganizationSummary(BaseModel):
    """Organization summary for lists."""

    id: str = Field(description="Organization ID")
    name: str = Field(description="Organization name")
    is_active: bool = Field(description="Active status")
    parent_id: str | None = Field(default=None, description="Parent organization ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class OrganizationResponse(BaseModel):
    """Organization detail response."""

    id: str = Field(description="Organization ID")
    name: str = Field(description="Organization name")
    description: str | None = Field(default=None, description="Description")
    is_active: bool = Field(description="Active status")
    parent_id: str | None = Field(default=None, description="Parent organization ID")
    settings: dict[str, Any] = Field(default_factory=dict, description="Organization settings")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class OrganizationListResponse(BaseModel):
    """Organization list response."""

    items: list[OrganizationSummary] = Field(description="List of organizations")
    pagination: PaginationMeta = Field(description="Pagination metadata")


class OrganizationCreateRequest(BaseModel):
    """Organization create request."""

    name: str = Field(description="Organization name", max_length=255)
    description: str | None = Field(default=None, description="Description")
    parent_id: str | None = Field(default=None, description="Parent organization ID")
    settings: dict[str, Any] = Field(default_factory=dict, description="Organization settings")

    model_config = {"json_schema_extra": {"example": {
        "name": "Acme Corporation",
        "description": "Acme Corporation security team",
        "settings": {"timezone": "UTC", "notification_email": "security@acme.com"},
    }}}


class OrganizationUpdateRequest(BaseModel):
    """Organization update request."""

    name: str | None = Field(default=None, description="Organization name", max_length=255)
    description: str | None = Field(default=None, description="Description")
    is_active: bool | None = Field(default=None, description="Active status")
    settings: dict[str, Any] | None = Field(default=None, description="Organization settings")
