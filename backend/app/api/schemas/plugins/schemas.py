"""Plugin Schemas for Sentinel SIEM.

Request and response DTOs for plugins.
"""

from __future__ import annotations

from typing import Any
from datetime import datetime

from pydantic import BaseModel, Field

from app.api.schemas.common.pagination import PaginationMeta


class PluginSummary(BaseModel):
    """Plugin summary for lists."""

    id: str = Field(description="Plugin ID")
    name: str = Field(description="Plugin name")
    plugin_type: str = Field(description="Plugin type")
    version: str = Field(description="Plugin version")
    is_enabled: bool = Field(description="Enabled status")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class PluginResponse(BaseModel):
    """Plugin detail response."""

    id: str = Field(description="Plugin ID")
    name: str = Field(description="Plugin name")
    description: str | None = Field(default=None, description="Description")
    plugin_type: str = Field(description="Plugin type")
    version: str = Field(description="Plugin version")
    author: str | None = Field(default=None, description="Plugin author")
    is_enabled: bool = Field(description="Enabled status")
    config_schema: dict[str, Any] | None = Field(default=None, description="Configuration schema")
    config: dict[str, Any] = Field(default_factory=dict, description="Current configuration")
    dependencies: list[str] = Field(default_factory=list, description="Plugin dependencies")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional metadata")
    created_at: datetime = Field(description="Creation timestamp")
    updated_at: datetime = Field(description="Last update timestamp")

    model_config = {"from_attributes": True}


class PluginListResponse(BaseModel):
    """Plugin list response."""

    items: list[PluginSummary] = Field(description="List of plugins")
    pagination: PaginationMeta = Field(description="Pagination metadata")


class PluginCreateRequest(BaseModel):
    """Plugin install request."""

    name: str = Field(description="Plugin name", max_length=255)
    description: str | None = Field(default=None, description="Description")
    plugin_type: str = Field(description="Plugin type")
    version: str = Field(description="Plugin version")
    author: str | None = Field(default=None, description="Plugin author")
    config: dict[str, Any] = Field(default_factory=dict, description="Configuration")

    model_config = {"json_schema_extra": {"example": {
        "name": "Nessus Scanner",
        "description": "Tenable Nessus integration plugin",
        "plugin_type": "scanner",
        "version": "1.0.0",
        "author": "Sentinel Team",
        "config": {"api_url": "https://nessus.example.com", "api_key": "***"},
    }}}


class PluginUpdateRequest(BaseModel):
    """Plugin update request."""

    description: str | None = Field(default=None, description="Description")
    version: str | None = Field(default=None, description="Plugin version")
    is_enabled: bool | None = Field(default=None, description="Enabled status")
    config: dict[str, Any] | None = Field(default=None, description="Configuration")
