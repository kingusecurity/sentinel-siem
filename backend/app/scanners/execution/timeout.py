"""Timeout for Sentinel SIEM.

Execution timeout management.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Callable

import structlog

from app.scanners.core.execution import ScannerExecution, ExecutionState

logger = structlog.get_logger()


class TimeoutConfig:
    """Timeout configuration."""

    def __init__(
        self,
        default_timeout_seconds: int = 3600,
        max_timeout_seconds: int = 86400,
        warning_threshold_percent: float = 80.0,
    ) -> None:
        """Initialize timeout config.

        Args:
            default_timeout_seconds: Default timeout.
            max_timeout_seconds: Maximum timeout.
            warning_threshold_percent: Warning threshold percentage.
        """
        self.default_timeout_seconds = default_timeout_seconds
        self.max_timeout_seconds = max_timeout_seconds
        self.warning_threshold_percent = warning_threshold_percent


class TimeoutManager:
    """Timeout manager.

    Manages execution timeouts.

    Example:
        manager = TimeoutManager(config)
        await manager.start_timeout(execution, callback)
    """

    def __init__(self, config: TimeoutConfig | None = None) -> None:
        """Initialize timeout manager.

        Args:
            config: Timeout configuration.
        """
        self._config = config or TimeoutConfig()
        self._active_timeouts: dict[str, asyncio.Task] = {}
        self._warnings_sent: set[str] = set()

    @property
    def active_count(self) -> int:
        """Get active timeout count."""
        return len(self._active_timeouts)

    async def start_timeout(
        self,
        execution: ScannerExecution,
        timeout_seconds: int | None = None,
        on_timeout: Callable[..., Any] | None = None,
        on_warning: Callable[..., Any] | None = None,
    ) -> None:
        """Start timeout for execution.

        Args:
            execution: Execution.
            timeout_seconds: Timeout in seconds.
            on_timeout: Timeout callback.
            on_warning: Warning callback.
        """
        timeout = timeout_seconds or self._config.default_timeout_seconds
        timeout = min(timeout, self._config.max_timeout_seconds)

        # Create timeout task
        task = asyncio.create_task(
            self._timeout_handler(
                execution,
                timeout,
                on_timeout,
                on_warning,
            )
        )
        self._active_timeouts[execution.execution_id] = task

        logger.debug(
            "timeout_started",
            execution_id=execution.execution_id,
            timeout_seconds=timeout,
        )

    async def cancel_timeout(self, execution_id: str) -> None:
        """Cancel timeout for execution.

        Args:
            execution_id: Execution ID.
        """
        task = self._active_timeouts.pop(execution_id, None)
        if task:
            task.cancel()
            self._warnings_sent.discard(execution_id)

            logger.debug(
                "timeout_cancelled",
                execution_id=execution_id,
            )

    async def _timeout_handler(
        self,
        execution: ScannerExecution,
        timeout_seconds: int,
        on_timeout: Callable[..., Any] | None,
        on_warning: Callable[..., Any] | None,
    ) -> None:
        """Handle timeout.

        Args:
            execution: Execution.
            timeout_seconds: Timeout.
            on_timeout: Timeout callback.
            on_warning: Warning callback.
        """
        warning_time = timeout_seconds * (self._config.warning_threshold_percent / 100)

        try:
            # Send warning if applicable
            if on_warning and warning_time < timeout_seconds:
                await asyncio.sleep(warning_time)
                if execution.execution_id in self._active_timeouts:
                    await self._send_warning(execution, on_warning, warning_time)

                    # Wait remaining time
                    remaining = timeout_seconds - warning_time
                    await asyncio.sleep(remaining)
            else:
                await asyncio.sleep(timeout_seconds)

            # Timeout reached
            await self._handle_timeout(execution, on_timeout)

        except asyncio.CancelledError:
            # Task was cancelled (normal)
            pass
        finally:
            self._active_timeouts.pop(execution.execution_id, None)
            self._warnings_sent.discard(execution.execution_id)

    async def _send_warning(
        self,
        execution: ScannerExecution,
        on_warning: Callable[..., Any],
        elapsed: float,
    ) -> None:
        """Send timeout warning.

        Args:
            execution: Execution.
            on_warning: Warning callback.
            elapsed: Elapsed time.
        """
        if execution.execution_id in self._warnings_sent:
            return

        self._warnings_sent.add(execution.execution_id)

        logger.warning(
            "timeout_warning",
            execution_id=execution.execution_id,
            elapsed_seconds=elapsed,
        )

        try:
            if asyncio.iscoroutinefunction(on_warning):
                await on_warning(execution, elapsed)
            else:
                on_warning(execution, elapsed)
        except Exception as e:
            logger.error(
                "warning_callback_error",
                execution_id=execution.execution_id,
                error=str(e),
            )

    async def _handle_timeout(
        self,
        execution: ScannerExecution,
        on_timeout: Callable[..., Any] | None,
    ) -> None:
        """Handle timeout.

        Args:
            execution: Execution.
            on_timeout: Timeout callback.
        """
        execution.timeout()

        logger.warning(
            "timeout_reached",
            execution_id=execution.execution_id,
        )

        if on_timeout:
            try:
                if asyncio.iscoroutinefunction(on_timeout):
                    await on_timeout(execution)
                else:
                    on_timeout(execution)
            except Exception as e:
                logger.error(
                    "timeout_callback_error",
                    execution_id=execution.execution_id,
                    error=str(e),
                )

    def get_active_timeouts(self) -> list[str]:
        """Get active timeout execution IDs.

        Returns:
            List of execution IDs.
        """
        return list(self._active_timeouts.keys())

    def cancel_all(self) -> None:
        """Cancel all active timeouts."""
        for task in self._active_timeouts.values():
            task.cancel()
        self._active_timeouts.clear()
        self._warnings_sent.clear()
