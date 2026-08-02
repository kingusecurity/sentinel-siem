"""API Health Endpoints for Sentinel SIEM.

Health check, liveness, readiness, and status endpoints.
"""

from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field

from app.api.constants import API_VERSION


class HealthResponse(BaseModel):
    """Health check response."""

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
    checks: dict[str, Any] = Field(
        default_factory=dict,
        description="Component health checks",
    )


class LivenessResponse(BaseModel):
    """Liveness probe response."""

    status: str = Field(
        default="alive",
        description="Liveness status",
    )
    timestamp: float = Field(
        description="Current timestamp",
    )


class ReadinessResponse(BaseModel):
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


class StatusResponse(BaseModel):
    """Application status response."""

    name: str = Field(
        default="Sentinel SIEM",
        description="Application name",
    )
    version: str = Field(
        default=API_VERSION,
        description="API version",
    )
    environment: str = Field(
        description="Deployment environment",
    )
    status: str = Field(
        default="operational",
        description="Application status",
    )
    uptime: float = Field(
        description="Uptime in seconds",
    )
    features: dict[str, bool] = Field(
        default_factory=dict,
        description="Feature flags",
    )


def create_health_response(
    startup_time: float,
    checks: dict[str, Any] | None = None,
) -> HealthResponse:
    """Create health response.

    Args:
        startup_time: Application startup timestamp.
        checks: Component health checks.

    Returns:
        Health response.
    """
    return HealthResponse(
        status="healthy",
        uptime=time.time() - startup_time,
        checks=checks or {},
    )


def create_liveness_response() -> LivenessResponse:
    """Create liveness response.

    Returns:
        Liveness response.
    """
    return LivenessResponse(
        status="alive",
        timestamp=time.time(),
    )


def create_readiness_response(
    ready: bool = True,
    checks: dict[str, bool] | None = None,
) -> ReadinessResponse:
    """Create readiness response.

    Args:
        ready: Whether service is ready.
        checks: Readiness checks.

    Returns:
        Readiness response.
    """
    return ReadinessResponse(
        status="ready" if ready else "not_ready",
        ready=ready,
        checks=checks or {},
    )


def create_status_response(
    startup_time: float,
    environment: str = "development",
    features: dict[str, bool] | None = None,
) -> StatusResponse:
    """Create status response.

    Args:
        startup_time: Application startup timestamp.
        environment: Deployment environment.
        features: Feature flags.

    Returns:
        Status response.
    """
    return StatusResponse(
        environment=environment,
        uptime=time.time() - startup_time,
        features=features or {},
    )
