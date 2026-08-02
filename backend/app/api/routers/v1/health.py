"""Health Router for Sentinel SIEM.

Health check and status endpoints.
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request, Depends

from app.api.health import (
    HealthResponse,
    LivenessResponse,
    ReadinessResponse,
    StatusResponse,
    create_health_response,
    create_liveness_response,
    create_readiness_response,
    create_status_response,
)
from app.api.responses import APIResponse, create_success_response

router = APIRouter()


@router.get(
    "/health",
    response_model=APIResponse[HealthResponse],
    summary="Health Check",
    description="Check overall system health",
    operation_id="health_check",
)
async def health_check(request: Request) -> APIResponse:
    """Check system health.

    Returns health status of all system components.

    Returns:
        Health status response.
    """
    startup_time = getattr(request.app.state, "startup_time", time.time())
    health = create_health_response(startup_time)

    return create_success_response(data=health.model_dump())


@router.get(
    "/health/live",
    response_model=APIResponse[LivenessResponse],
    summary="Liveness Probe",
    description="Kubernetes liveness probe endpoint",
    operation_id="liveness_probe",
)
async def liveness_probe() -> APIResponse:
    """Liveness probe for Kubernetes.

    Returns alive status if the service is running.

    Returns:
        Liveness status response.
    """
    liveness = create_liveness_response()

    return create_success_response(data=liveness.model_dump())


@router.get(
    "/health/ready",
    response_model=APIResponse[ReadinessResponse],
    summary="Readiness Probe",
    description="Kubernetes readiness probe endpoint",
    operation_id="readiness_probe",
)
async def readiness_probe() -> APIResponse:
    """Readiness probe for Kubernetes.

    Returns ready status if the service can accept traffic.

    Returns:
        Readiness status response.
    """
    # TODO: Check database, Redis, and other dependencies
    checks = {
        "database": True,
        "redis": True,
        "plugins": True,
    }

    ready = create_readiness_response(
        ready=all(checks.values()),
        checks=checks,
    )

    return create_success_response(data=ready.model_dump())


@router.get(
    "/status",
    response_model=APIResponse[StatusResponse],
    summary="Application Status",
    description="Get detailed application status",
    operation_id="application_status",
)
async def application_status(request: Request) -> APIResponse:
    """Get application status.

    Returns detailed status including feature flags.

    Returns:
        Application status response.
    """
    startup_time = getattr(request.app.state, "startup_time", time.time())

    # TODO: Get from configuration
    features = {
        "ai_analysis": True,
        "scheduled_scans": True,
        "report_generation": True,
        "plugin_marketplace": False,
    }

    status = create_status_response(
        startup_time=startup_time,
        features=features,
    )

    return create_success_response(data=status.model_dump())


@router.get(
    "/version",
    response_model=APIResponse[dict[str, str]],
    summary="API Version",
    description="Get API version information",
    operation_id="api_version",
)
async def api_version() -> APIResponse:
    """Get API version.

    Returns version information.

    Returns:
        Version response.
    """
    from app.api.constants import API_VERSION

    version_info = {
        "version": API_VERSION,
        "api_version": "v1",
        "min_client_version": "0.3.0",
    }

    return create_success_response(data=version_info)
