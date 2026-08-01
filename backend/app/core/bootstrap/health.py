"""Health check framework for Sentinel SIEM.

Provides infrastructure for service health checks: dependency
checks, dependency status, and diagnostics. No health check
implementations — only the framework.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from app.core.bootstrap.constants import HealthStatus


class HealthCheckError(Exception):
    """Raised when a health check fails."""
    pass


@dataclass
class HealthCheckResult:
    """Result of a health check.

    Attributes:
        name: Name of the health check.
        status: The health status.
        message: Optional message.
        duration_ms: Check duration in milliseconds.
        data: Additional diagnostic data.
        timestamp: When the check was performed.
    """

    name: str
    status: str
    message: str = ""
    duration_ms: float = 0.0
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class HealthCheckManager:
    """Manages health checks for services.

    Provides infrastructure for registering and running health
    checks that report service health status.

    Example:
        manager = HealthCheckManager()

        @manager.register("database")
        async def check_database():
            await db.execute("SELECT 1")
            return {"status": "healthy"}

        results = await manager.check_all()
    """

    def __init__(self) -> None:
        self._checks: dict[str, Any] = {}

    def register(
        self,
        name: str | None = None,
        priority: int = 100,
    ) -> Any:
        """Register a health check function.

        Can be used as a decorator:

            @manager.register("database")
            async def check_db():
                ...

        Args:
            name: Name for the health check.
            priority: Check priority (lower = earlier).

        Returns:
            Decorator function.
        """
        def decorator(func: Any) -> Any:
            check_name = name or func.__name__
            self._checks[check_name] = {
                "func": func,
                "priority": priority,
            }
            return func
        return decorator

    def add(self, name: str, func: Any, priority: int = 100) -> None:
        """Register a health check function directly.

        Args:
            name: Name for the health check.
            func: The health check function.
            priority: Check priority (lower = earlier).
        """
        self._checks[name] = {
            "func": func,
            "priority": priority,
        }

    async def check(self, name: str) -> HealthCheckResult:
        """Run a single health check.

        Args:
            name: The health check name.

        Returns:
            The health check result.

        Raises:
            KeyError: If the health check is not registered.
        """
        if name not in self._checks:
            raise KeyError(f"Health check '{name}' not registered")

        check = self._checks[name]
        start_time = time.monotonic()

        try:
            import inspect
            func = check["func"]
            if inspect.iscoroutinefunction(func):
                result = await func()
            else:
                result = func()

            duration_ms = (time.monotonic() - start_time) * 1000

            if isinstance(result, dict):
                status = result.get("status", HealthStatus.HEALTHY)
                message = result.get("message", "")
                data = {k: v for k, v in result.items() if k not in ("status", "message")}
            else:
                status = HealthStatus.HEALTHY
                message = str(result) if result else ""
                data = {}

            return HealthCheckResult(
                name=name,
                status=status,
                message=message,
                duration_ms=round(duration_ms, 2),
                data=data,
            )

        except Exception as e:
            duration_ms = (time.monotonic() - start_time) * 1000
            return HealthCheckResult(
                name=name,
                status=HealthStatus.UNHEALTHY,
                message=str(e),
                duration_ms=round(duration_ms, 2),
                data={"error": type(e).__name__},
            )

    async def check_all(self) -> list[HealthCheckResult]:
        """Run all registered health checks.

        Returns:
            List of health check results.
        """
        sorted_checks = sorted(
            self._checks.items(),
            key=lambda x: x[1]["priority"],
        )

        results: list[HealthCheckResult] = []
        for name, _ in sorted_checks:
            result = await self.check(name)
            results.append(result)

        return results

    def get_overall_status(self, results: list[HealthCheckResult]) -> str:
        """Determine overall status from check results.

        Returns:
            Overall health status (healthy/degraded/unhealthy).
        """
        if not results:
            return HealthStatus.HEALTHY

        statuses = [r.status for r in results]

        if HealthStatus.UNHEALTHY in statuses:
            return HealthStatus.UNHEALTHY
        elif HealthStatus.DEGRADED in statuses:
            return HealthStatus.DEGRADED
        else:
            return HealthStatus.HEALTHY

    @property
    def check_count(self) -> int:
        """Return the number of registered health checks."""
        return len(self._checks)

    def has_check(self, name: str) -> bool:
        """Check if a health check is registered."""
        return name in self._checks

    def remove(self, name: str) -> None:
        """Remove a health check."""
        self._checks.pop(name, None)

    def clear(self) -> None:
        """Remove all health checks."""
        self._checks.clear()
