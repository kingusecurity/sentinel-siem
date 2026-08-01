"""Health Check for Sentinel SIEM.

System health monitoring and status checks.
"""

from __future__ import annotations

import time
from enum import Enum
from typing import Any
from dataclasses import dataclass, field
from datetime import datetime


class HealthStatus(str, Enum):
    """Health status enumeration."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


@dataclass
class ComponentHealth:
    """Health status of a component."""

    name: str
    status: HealthStatus
    message: str = ""
    latency_ms: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class HealthReport:
    """Overall health report."""

    status: HealthStatus
    components: list[ComponentHealth] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)
    version: str = ""

    @property
    def is_healthy(self) -> bool:
        """Check if system is healthy."""
        return self.status == HealthStatus.HEALTHY


class HealthChecker:
    """System health checker.

    Example:
        checker = HealthChecker()
        checker.register("database", check_database_health)
        report = await checker.check_all()
    """

    def __init__(self) -> None:
        """Initialize the health checker."""
        self._checks: dict[str, Any] = {}

    def register(
        self,
        name: str,
        check_func: Any,
    ) -> None:
        """Register a health check.

        Args:
            name: Component name.
            check_func: Async function returning ComponentHealth.
        """
        self._checks[name] = check_func

    async def check_all(self) -> HealthReport:
        """Run all health checks.

        Returns:
            Health report.
        """
        components = []
        overall_status = HealthStatus.HEALTHY

        for name, check_func in self._checks.items():
            try:
                start = time.time()
                component = await check_func()
                component.latency_ms = (time.time() - start) * 1000
                components.append(component)

                if component.status == HealthStatus.UNHEALTHY:
                    overall_status = HealthStatus.UNHEALTHY
                elif component.status == HealthStatus.DEGRADED and overall_status != HealthStatus.UNHEALTHY:
                    overall_status = HealthStatus.DEGRADED
            except Exception as e:
                components.append(ComponentHealth(
                    name=name,
                    status=HealthStatus.UNHEALTHY,
                    message=str(e),
                ))
                overall_status = HealthStatus.UNHEALTHY

        return HealthReport(
            status=overall_status,
            components=components,
        )

    async def check_component(self, name: str) -> ComponentHealth:
        """Check a specific component.

        Args:
            name: Component name.

        Returns:
            Component health status.
        """
        check_func = self._checks.get(name)
        if check_func is None:
            return ComponentHealth(
                name=name,
                status=HealthStatus.UNHEALTHY,
                message=f"Check not registered for {name}",
            )

        try:
            start = time.time()
            component = await check_func()
            component.latency_ms = (time.time() - start) * 1000
            return component
        except Exception as e:
            return ComponentHealth(
                name=name,
                status=HealthStatus.UNHEALTHY,
                message=str(e),
            )
