"""Common Metadata Schemas for Sentinel SIEM.

Application metadata and health status models.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from app.api.constants import API_VERSION, API_TITLE


class ApplicationMetadata(BaseModel):
    """Application metadata response."""

    name: str = Field(
        default=API_TITLE,
        description="Application name",
    )
    version: str = Field(
        default=API_VERSION,
        description="API version",
    )
    environment: str = Field(
        description="Deployment environment",
    )
    uptime: float = Field(
        description="Application uptime in seconds",
    )
    build_info: dict[str, Any] | None = Field(
        default=None,
        description="Build information",
    )


class VersionInfo(BaseModel):
    """Version information response."""

    api_version: str = Field(
        default=API_VERSION,
        description="API version",
    )
    min_client_version: str | None = Field(
        default=None,
        description="Minimum supported client version",
    )
    deprecated_versions: list[str] = Field(
        default_factory=list,
        description="Deprecated API versions",
    )


class HealthCheck(BaseModel):
    """Individual health check."""

    name: str = Field(
        description="Component name",
    )
    status: str = Field(
        description="Component status",
    )
    latency_ms: float | None = Field(
        default=None,
        description="Check latency in milliseconds",
    )
    message: str | None = Field(
        default=None,
        description="Status message",
    )


class HealthStatus(BaseModel):
    """Health status response."""

    status: str = Field(
        description="Overall health status",
    )
    version: str = Field(
        default=API_VERSION,
        description="API version",
    )
    uptime: float = Field(
        description="Uptime in seconds",
    )
    checks: list[HealthCheck] = Field(
        default_factory=list,
        description="Component health checks",
    )


class LivenessStatus(BaseModel):
    """Liveness probe response."""

    status: str = Field(
        default="alive",
        description="Liveness status",
    )
    timestamp: float = Field(
        description="Current timestamp",
    )


class ReadinessStatus(BaseModel):
    """Readiness probe response."""

    status: str = Field(
        description="Readiness status",
    )
    ready: bool = Field(
        description="Whether the service is ready",
    )
    checks: dict[str, bool] = Field(
        default_factory=dict,
        description="Readiness checks",
    )
