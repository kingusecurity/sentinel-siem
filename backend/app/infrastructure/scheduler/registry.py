"""Job Registry for Sentinel SIEM.

Centralized job registration and configuration.
"""

from __future__ import annotations

from typing import Any

from app.infrastructure.scheduler.scheduler import Scheduler
from app.infrastructure.scheduler import jobs


class JobRegistry:
    """Registry for scheduled jobs.

    Example:
        registry = JobRegistry(scheduler)
        registry.register_defaults()
        await scheduler.start()
    """

    def __init__(self, scheduler: Scheduler) -> None:
        """Initialize the job registry.

        Args:
            scheduler: The scheduler instance.
        """
        self._scheduler = scheduler

    def register_defaults(self) -> None:
        """Register default jobs."""
        self._scheduler.add_job(
            "cleanup_scans",
            jobs.cleanup_old_scans,
            interval_seconds=86400,  # Daily
            kwargs={"retention_days": 90},
        )

        self._scheduler.add_job(
            "cleanup_reports",
            jobs.cleanup_old_reports,
            interval_seconds=86400,  # Daily
            kwargs={"retention_days": 180},
        )

        self._scheduler.add_job(
            "aggregate_metrics",
            jobs.aggregate_metrics,
            interval_seconds=3600,  # Hourly
        )

        self._scheduler.add_job(
            "check_licenses",
            jobs.check_expiring_licenses,
            interval_seconds=86400,  # Daily
        )

        self._scheduler.add_job(
            "sync_assets",
            jobs.sync_asset_inventory,
            interval_seconds=21600,  # Every 6 hours
        )

        self._scheduler.add_job(
            "generate_reports",
            jobs.generate_scheduled_reports,
            interval_seconds=3600,  # Hourly
        )

        self._scheduler.add_job(
            "health_check",
            jobs.health_check,
            interval_seconds=300,  # Every 5 minutes
        )

    def register_custom(
        self,
        name: str,
        job_func: Any,
        interval_seconds: int = 3600,
        **kwargs: Any,
    ) -> None:
        """Register a custom job.

        Args:
            name: Job name.
            job_func: The async function.
            interval_seconds: Execution interval.
            **kwargs: Additional arguments.
        """
        self._scheduler.add_job(
            name,
            job_func,
            interval_seconds=interval_seconds,
            kwargs=kwargs,
        )
