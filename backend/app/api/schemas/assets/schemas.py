"""Asset Schemas for Sentinel SIEM.

Request and response DTOs for assets.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field

from app.api.schemas.common.pagination import PaginationMeta


class AssetSummary(BaseModel):
    """Asset summary for lists."""

    id: str = Field(description="Asset ID")
    hostname: str | None = Field(default=None, description="Hostname")
    ip_address: str | None = Field(default=None, description="IP address")
    asset_type: str = Field(description="Asset type")
    status: str = Field(description="Asset status")
    organization_id: str = Field(description="Organization ID")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")
    last_seen: datetime | None = Field(default=None, description="Last seen timestamp")

    model_config = {"from_attributes": True}


class AssetResponse(BaseModel):
    """Asset detail response."""

    id: str = Field(description="Asset ID")
    hostname: str | None = Field(default=None, description="Hostname")
    ip_address: str | None = Field(default=None, description="IP address")
    mac_address: str | None = Field(default=None, description="MAC address")
    asset_type: str = Field(description="Asset type")
    status: str = Field(description="Asset status")
    organization_id: str = Field(description="Organization ID")
    os_type: str | None = Field(default=None, description="Operating system type")
    os_version: str | None = Field(default=None, description="Operating system version")
    tags: list[str] = Field(default_factory=list, description="Asset tags")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")
    last_seen: datetime | None = Field(default=None, description="Last seen timestamp")

    model_config = {"from_attributes": True}


class AssetListResponse(BaseModel):
    """Asset list response."""

    items: list[AssetSummary] = Field(description="List of assets")
    pagination: PaginationMeta = Field(description="Pagination metadata")


class AssetCreateRequest(BaseModel):
    """Asset create request."""

    hostname: str | None = Field(default=None, description="Hostname", max_length=255)
    ip_address: str | None = Field(default=None, description="IP address")
    mac_address: str | None = Field(default=None, description="MAC address")
    asset_type: str = Field(description="Asset type")
    organization_id: str = Field(description="Organization ID")
    os_type: str | None = Field(default=None, description="Operating system type")
    os_version: str | None = Field(default=None, description="Operating system version")
    tags: list[str] = Field(default_factory=list, description="Asset tags")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional metadata")

    model_config = {"json_schema_extra": {"example": {
        "hostname": "web-server-01",
        "ip_address": "192.168.1.100",
        "asset_type": "server",
        "organization_id": "org-123",
        "os_type": "linux",
        "os_version": "Ubuntu 22.04",
        "tags": ["production", "web"],
    }}}


class AssetUpdateRequest(BaseModel):
    """Asset update request."""

    hostname: str | None = Field(default=None, description="Hostname", max_length=255)
    ip_address: str | None = Field(default=None, description="IP address")
    asset_type: str | None = Field(default=None, description="Asset type")
    status: str | None = Field(default=None, description="Asset status")
    os_type: str | None = Field(default=None, description="Operating system type")
    os_version: str | None = Field(default=None, description="Operating system version")
    tags: list[str] | None = Field(default=None, description="Asset tags")
    metadata: dict[str, Any] | None = Field(default=None, description="Additional metadata")
