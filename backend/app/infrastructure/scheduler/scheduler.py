"""Scheduler for Sentinel SIEM.

Background job scheduler implementation.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable, Coroutine
from dataclasses import dataclass
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


@dataclass
class ScheduledJob:
    """Scheduled job definition."""

    name: str
    func: Callable[..., Coroutine[Any, Any, Any]]
    interval_seconds: int
    args: tuple = ()
    kwargs: dict[str, Any] | None = None
    enabled: bool = True
    last_run: datetime | None = None
    next_run: datetime | None = None


class Scheduler:
    """Background job scheduler.

    Example:
        scheduler = Scheduler()

        async def cleanup_old_scans():
            ...

        scheduler.add_job("cleanup", cleanup_old_scans, interval_seconds=3600)
        await scheduler.start()
    """

    def __init__(self) -> None:
        """Initialize the scheduler."""
        self._jobs: dict[str, ScheduledJob] = {}
        self._running = False
        self._task: asyncio.Task | None = None

    def add_job(
        self,
        name: str,
        func: Callable[..., Coroutine[Any, Any, Any]],
        interval_seconds: int = 60,
        args: tuple = (),
        kwargs: dict[str, Any] | None = None,
    ) -> None:
        """Add a scheduled job.

        Args:
            name: Job name.
            func: The async function to execute.
            interval_seconds: Execution interval in seconds.
            args: Positional arguments.
            kwargs: Keyword arguments.
        """
        self._jobs[name] = ScheduledJob(
            name=name,
            func=func,
            interval_seconds=interval_seconds,
            args=args,
            kwargs=kwargs,
        )

    def remove_job(self, name: str) -> None:
        """Remove a scheduled job.

        Args:
            name: Job name.
        """
        self._jobs.pop(name, None)

    def enable_job(self, name: str) -> None:
        """Enable a scheduled job.

        Args:
            name: Job name.
        """
        if name in self._jobs:
            self._jobs[name].enabled = True

    def disable_job(self, name: str) -> None:
        """Disable a scheduled job.

        Args:
            name: Job name.
        """
        if name in self._jobs:
            self._jobs[name].enabled = False

    async def start(self) -> None:
        """Start the scheduler."""
        if self._running:
            return

        self._running = True
        self._task = asyncio.create_task(self._run_loop())
        logger.info("Scheduler started")

    async def stop(self) -> None:
        """Stop the scheduler."""
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        logger.info("Scheduler stopped")

    async def _run_loop(self) -> None:
        """Main scheduler loop."""
        while self._running:
            now = datetime.now()

            for job in self._jobs.values():
                if not job.enabled:
                    continue

                if job.next_run is None or now >= job.next_run:
                    try:
                        await job.func(*job.args, **(job.kwargs or {}))
                        job.last_run = now
                        job.next_run = datetime.fromtimestamp(
                            now.timestamp() + job.interval_seconds
                        )
                    except Exception as e:
                        logger.error(f"Job {job.name} failed: {e}")

            await asyncio.sleep(1)

    def get_jobs(self) -> list[dict[str, Any]]:
        """Get all scheduled jobs.

        Returns:
            List of job info dicts.
        """
        return [
            {
                "name": job.name,
                "interval_seconds": job.interval_seconds,
                "enabled": job.enabled,
                "last_run": job.last_run.isoformat() if job.last_run else None,
                "next_run": job.next_run.isoformat() if job.next_run else None,
            }
            for job in self._jobs.values()
        ]
