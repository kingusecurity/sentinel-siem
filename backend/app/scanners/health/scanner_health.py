"""Scanner Health for Sentinel SIEM.

Scanner health monitoring.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Callable

import structlog

from app.scanners.core.scanner import BaseScanner, ScannerHealth, ScannerStatus

logger = structlog.get_logger()


class HealthCheckResult:
    """Health check result."""

    def __init__(
        self,
        scanner_id: str,
        status: ScannerStatus,
        message: str = "",
        details: dict[str, Any] | None = None,
        checked_at: datetime | None = None,
    ) -> None:
        """Initialize health check result.

        Args:
            scanner_id: Scanner ID.
            status: Health status.
            message: Status message.
            details: Additional details.
            checked_at: Check time.
        """
        self.scanner_id = scanner_id
        self.status = status
        self.message = message
        self.details = details or {}
        self.checked_at = checked_at or datetime.now(timezone.utc)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "scanner_id": self.scanner_id,
            "status": self.status.value,
            "message": self.message,
            "details": self.details,
            "checked_at": self.checked_at.isoformat(),
        }


class ScannerHealthMonitor:
    """Scanner health monitor.

    Monitors scanner health status.

    Example:
        monitor = ScannerHealthMonitor(registry)
        await monitor.check_all()
        status = monitor.get_status("nmap")
    """

    def __init__(self, registry: Any = None) -> None:
        """Initialize health monitor.

        Args:
            registry: Scanner registry.
        """
        self._registry = registry
        self._health_results: dict[str, HealthCheckResult] = {}
        self._check_interval: int = 300  # 5 minutes
        self._running = False
        self._callbacks: list[Callable[..., Any]] = []

    def set_check_interval(self, interval_seconds: int) -> None:
        """Set health check interval.

        Args:
            interval_seconds: Interval in seconds.
        """
        self._check_interval = interval_seconds

    def add_callback(self, callback: Callable[..., Any]) -> None:
        """Add health change callback.

        Args:
            callback: Callback function.
        """
        self._callbacks.append(callback)

    async def start(self) -> None:
        """Start health monitoring."""
        self._running = True
        asyncio.create_task(self._monitor_loop())

        logger.info(
            "health_monitor_started",
            interval=self._check_interval,
        )

    async def stop(self) -> None:
        """Stop health monitoring."""
        self._running = False
        logger.info("health_monitor_stopped")

    async def _monitor_loop(self) -> None:
        """Monitor loop."""
        while self._running:
            await self.check_all()
            await asyncio.sleep(self._check_interval)

    async def check_all(self) -> dict[str, HealthCheckResult]:
        """Check all scanners.

        Returns:
            Health check results.
        """
        if not self._registry:
            return {}

        scanners = self._registry.list_scanners()
        results = {}

        for scanner in scanners:
            try:
                result = await self.check_scanner(scanner)
                results[scanner.scanner_id] = result
            except Exception as e:
                logger.error(
                    "health_check_error",
                    scanner_id=scanner.scanner_id,
                    error=str(e),
                )

        return results

    async def check_scanner(self, scanner: BaseScanner) -> HealthCheckResult:
        """Check single scanner.

        Args:
            scanner: Scanner to check.

        Returns:
            Health check result.
        """
        try:
            health = await scanner.health_check()

            result = HealthCheckResult(
                scanner_id=scanner.scanner_id,
                status=health.status,
                message="Scanner is healthy" if health.status == ScannerStatus.READY else f"Scanner status: {health.status.value}",
                details={
                    "uptime_seconds": health.uptime_seconds,
                    "total_executions": health.total_executions,
                    "success_rate": health.success_rate,
                },
            )
        except Exception as e:
            result = HealthCheckResult(
                scanner_id=scanner.scanner_id,
                status=ScannerStatus.ERROR,
                message=f"Health check failed: {e}",
            )

        # Store result
        old_result = self._health_results.get(scanner.scanner_id)
        self._health_results[scanner.scanner_id] = result

        # Notify callbacks if status changed
        if old_result and old_result.status != result.status:
            await self._notify_callbacks(scanner.scanner_id, old_result, result)

        return result

    async def _notify_callbacks(
        self,
        scanner_id: str,
        old_result: HealthCheckResult,
        new_result: HealthCheckResult,
    ) -> None:
        """Notify callbacks of health change.

        Args:
            scanner_id: Scanner ID.
            old_result: Old result.
            new_result: New result.
        """
        for callback in self._callbacks:
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(scanner_id, old_result, new_result)
                else:
                    callback(scanner_id, old_result, new_result)
            except Exception as e:
                logger.error(
                    "health_callback_error",
                    scanner_id=scanner_id,
                    error=str(e),
                )

    def get_status(self, scanner_id: str) -> HealthCheckResult | None:
        """Get scanner health status.

        Args:
            scanner_id: Scanner ID.

        Returns:
            Health check result or None.
        """
        return self._health_results.get(scanner_id)

    def get_all_statuses(self) -> dict[str, HealthCheckResult]:
        """Get all scanner health statuses.

        Returns:
            All health check results.
        """
        return self._health_results.copy()

    def get_unhealthy_scanners(self) -> list[str]:
        """Get unhealthy scanner IDs.

        Returns:
            List of unhealthy scanner IDs.
        """
        return [
            scanner_id
            for scanner_id, result in self._health_results.items()
            if result.status != ScannerStatus.READY
        ]

    def get_health_summary(self) -> dict[str, Any]:
        """Get health summary.

        Returns:
            Health summary.
        """
        total = len(self._health_results)
        healthy = sum(
            1 for r in self._health_results.values()
            if r.status == ScannerStatus.READY
        )
        unhealthy = sum(
            1 for r in self._health_results.values()
            if r.status == ScannerStatus.ERROR
        )

        return {
            "total_scanners": total,
            "healthy": healthy,
            "unhealthy": unhealthy,
            "unknown": total - healthy - unhealthy,
            "health_percentage": (healthy / total * 100) if total > 0 else 0,
        }
