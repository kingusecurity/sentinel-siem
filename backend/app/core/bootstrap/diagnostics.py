"""Container diagnostics for Sentinel SIEM.

Provides introspection and debugging capabilities for the
DI container: registered services, dependency graphs,
resolution failures, validation reports, and startup timing.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from app.core.bootstrap.constants import ContainerState


@dataclass
class ServiceInfo:
    """Information about a registered service.

    Attributes:
        service_type: The service interface type.
        implementation_type: The implementation type.
        lifetime: The service lifetime.
        name: Optional service name.
        scope: The registration scope.
    """

    service_type: str
    implementation_type: str
    lifetime: str
    name: str | None = None
    scope: str | None = None


@dataclass
class ResolutionRecord:
    """Record of a service resolution attempt.

    Attributes:
        service_type: The service type being resolved.
        success: Whether the resolution succeeded.
        duration_ms: Resolution duration in milliseconds.
        error: Error message if resolution failed.
        timestamp: When the resolution was attempted.
    """

    service_type: str
    success: bool
    duration_ms: float = 0.0
    error: str | None = None
    timestamp: float = field(default_factory=time.time)


@dataclass
class StartupMetrics:
    """Metrics from the application startup.

    Attributes:
        total_duration_ms: Total startup duration.
        phases: Duration of each phase in milliseconds.
        services_count: Number of services registered.
        plugins_count: Number of plugins loaded.
        health_checks_count: Number of health checks.
    """

    total_duration_ms: float = 0.0
    phases: dict[str, float] = field(default_factory=dict)
    services_count: int = 0
    plugins_count: int = 0
    health_checks_count: int = 0


class DiagnosticsManager:
    """Manages container diagnostics and introspection.

    Provides debugging and monitoring capabilities for the
    DI container without requiring external tools.

    Example:
        diagnostics = DiagnosticsManager()
        info = diagnostics.get_registered_services()
        graph = diagnostics.get_dependency_graph()
    """

    def __init__(self) -> None:
        self._resolution_history: list[ResolutionRecord] = []
        self._startup_metrics = StartupMetrics()
        self._state = ContainerState.CREATED
        self._start_time: float | None = None
        self._phase_timings: dict[str, float] = {}

    def record_resolution(
        self,
        service_type: str,
        success: bool,
        duration_ms: float,
        error: str | None = None,
    ) -> None:
        """Record a service resolution attempt."""
        self._resolution_history.append(ResolutionRecord(
            service_type=service_type,
            success=success,
            duration_ms=duration_ms,
            error=error,
        ))

    def start_phase(self, phase: str) -> None:
        """Start timing a startup phase."""
        self._phase_timings[phase] = time.monotonic()

    def end_phase(self, phase: str) -> float:
        """End timing a startup phase.

        Returns:
            Phase duration in milliseconds.
        """
        if phase in self._phase_timings:
            duration = (time.monotonic() - self._phase_timings[phase]) * 1000
            self._startup_metrics.phases[phase] = round(duration, 2)
            del self._phase_timings[phase]
            return round(duration, 2)
        return 0.0

    def set_state(self, state: str) -> None:
        """Update the container state."""
        self._state = state
        if state == ContainerState.RUNNING and self._start_time is None:
            self._start_time = time.time()

    def set_service_count(self, count: int) -> None:
        """Set the number of registered services."""
        self._startup_metrics.services_count = count

    def set_plugin_count(self, count: int) -> None:
        """Set the number of loaded plugins."""
        self._startup_metrics.plugins_count = count

    def set_health_check_count(self, count: int) -> None:
        """Set the number of health checks."""
        self._startup_metrics.health_checks_count = count

    def set_total_duration(self, duration_ms: float) -> None:
        """Set the total startup duration."""
        self._startup_metrics.total_duration_ms = duration_ms

    def get_registered_services(self) -> list[ServiceInfo]:
        """Get information about registered services.

        Returns:
            List of service information objects.
        """
        return []

    def get_dependency_graph(self) -> dict[str, list[str]]:
        """Get the dependency graph.

        Returns:
            Dictionary mapping service names to their dependencies.
        """
        return {}

    def get_resolution_history(self) -> list[ResolutionRecord]:
        """Get the history of resolution attempts."""
        return list(self._resolution_history)

    def get_resolution_stats(self) -> dict[str, Any]:
        """Get resolution statistics."""
        total = len(self._resolution_history)
        successful = sum(1 for r in self._resolution_history if r.success)
        failed = total - successful

        durations = [r.duration_ms for r in self._resolution_history]
        avg_duration = sum(durations) / len(durations) if durations else 0

        return {
            "total_resolutions": total,
            "successful": successful,
            "failed": failed,
            "average_duration_ms": round(avg_duration, 2),
        }

    def get_startup_metrics(self) -> StartupMetrics:
        """Get startup metrics."""
        return self._startup_metrics

    def get_state(self) -> str:
        """Get the current container state."""
        return self._state

    def get_summary(self) -> dict[str, Any]:
        """Get a summary of the container status.

        Returns:
            Dictionary with key diagnostic information.
        """
        return {
            "state": self._state,
            "services": self._startup_metrics.services_count,
            "plugins": self._startup_metrics.plugins_count,
            "health_checks": self._startup_metrics.health_checks_count,
            "startup_duration_ms": self._startup_metrics.total_duration_ms,
            "phase_timings": dict(self._startup_metrics.phases),
            "resolution_stats": self.get_resolution_stats(),
        }
