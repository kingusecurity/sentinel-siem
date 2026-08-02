"""Scheduler for Sentinel SIEM.

Scanner execution scheduling.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Callable

import structlog

from app.scanners.core.execution import ScannerExecution, ExecutionState, ExecutionPriority

logger = structlog.get_logger()


class ExecutionScheduler:
    """Execution scheduler.

    Schedules and manages scanner executions.

    Example:
        scheduler = ExecutionScheduler(max_concurrent=10)
        await scheduler.schedule(execution)
        await scheduler.start()
    """

    def __init__(self, max_concurrent: int = 10) -> None:
        """Initialize scheduler.

        Args:
            max_concurrent: Maximum concurrent executions.
        """
        self._max_concurrent = max_concurrent
        self._queue: asyncio.PriorityQueue[tuple[int, str, ScannerExecution]] = (
            asyncio.PriorityQueue()
        )
        self._running: dict[str, ScannerExecution] = {}
        self._completed: list[ScannerExecution] = []
        self._handlers: dict[str, Callable[..., Any]] = {}
        self._running_flag = False

    @property
    def queue_size(self) -> int:
        """Get queue size."""
        return self._queue.qsize()

    @property
    def running_count(self) -> int:
        """Get running count."""
        return len(self._running)

    @property
    def available_slots(self) -> int:
        """Get available execution slots."""
        return max(0, self._max_concurrent - self._running_count)

    def set_handler(self, state: str, handler: Callable[..., Any]) -> None:
        """Set state handler.

        Args:
            state: Execution state.
            handler: Handler function.
        """
        self._handlers[state] = handler

    async def schedule(self, execution: ScannerExecution) -> None:
        """Schedule execution.

        Args:
            execution: Execution to schedule.
        """
        # Calculate priority (lower number = higher priority)
        priority_map = {
            ExecutionPriority.CRITICAL: 0,
            ExecutionPriority.HIGH: 1,
            ExecutionPriority.NORMAL: 2,
            ExecutionPriority.LOW: 3,
        }
        priority = priority_map.get(execution.priority, 2)

        # Add to queue
        await self._queue.put((priority, execution.execution_id, execution))
        execution.state = ExecutionState.QUEUED

        logger.info(
            "execution_scheduled",
            execution_id=execution.execution_id,
            scanner_id=execution.scanner_id,
            priority=execution.priority.value,
            queue_size=self.queue_size,
        )

    async def start(self) -> None:
        """Start scheduler."""
        self._running_flag = True
        asyncio.create_task(self._process_queue())

        logger.info(
            "scheduler_started",
            max_concurrent=self._max_concurrent,
        )

    async def stop(self) -> None:
        """Stop scheduler."""
        self._running_flag = False

        # Wait for running executions to complete
        while self._running:
            await asyncio.sleep(0.1)

        logger.info("scheduler_stopped")

    async def _process_queue(self) -> None:
        """Process execution queue."""
        while self._running_flag:
            if self.available_slots > 0 and not self._queue.empty():
                try:
                    priority, exec_id, execution = await asyncio.wait_for(
                        self._queue.get(),
                        timeout=0.1,
                    )
                    await self._start_execution(execution)
                except asyncio.TimeoutError:
                    pass
            await asyncio.sleep(0.1)

    async def _start_execution(self, execution: ScannerExecution) -> None:
        """Start execution.

        Args:
            execution: Execution to start.
        """
        execution.state = ExecutionState.RUNNING
        execution.started_at = datetime.now(timezone.utc)
        self._running[execution.execution_id] = execution

        # Call handler if set
        handler = self._handlers.get("start")
        if handler:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(execution)
                else:
                    handler(execution)
            except Exception as e:
                logger.error(
                    "execution_handler_error",
                    execution_id=execution.execution_id,
                    error=str(e),
                )

        logger.info(
            "execution_started",
            execution_id=execution.execution_id,
            scanner_id=execution.scanner_id,
        )

    async def complete_execution(
        self,
        execution_id: str,
        result: dict[str, Any] | None = None,
    ) -> None:
        """Complete execution.

        Args:
            execution_id: Execution ID.
            result: Execution result.
        """
        execution = self._running.pop(execution_id, None)
        if not execution:
            return

        execution.complete(result)
        self._completed.append(execution)

        # Call handler if set
        handler = self._handlers.get("complete")
        if handler:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(execution)
                else:
                    handler(execution)
            except Exception as e:
                logger.error(
                    "completion_handler_error",
                    execution_id=execution_id,
                    error=str(e),
                )

        logger.info(
            "execution_completed",
            execution_id=execution_id,
            duration=execution.duration_seconds,
        )

    async def fail_execution(
        self,
        execution_id: str,
        error: str,
        can_retry: bool = True,
    ) -> None:
        """Fail execution.

        Args:
            execution_id: Execution ID.
            error: Error message.
            can_retry: Can retry.
        """
        execution = self._running.pop(execution_id, None)
        if not execution:
            return

        execution.fail(error)
        self._completed.append(execution)

        # Call handler if set
        handler = self._handlers.get("fail")
        if handler:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(execution, can_retry)
                else:
                    handler(execution, can_retry)
            except Exception as e:
                logger.error(
                    "failure_handler_error",
                    execution_id=execution_id,
                    error=str(e),
                )

        logger.info(
            "execution_failed",
            execution_id=execution_id,
            error=error,
        )

    async def cancel_execution(self, execution_id: str) -> None:
        """Cancel execution.

        Args:
            execution_id: Execution ID.
        """
        # Check if in queue
        # Note: asyncio.PriorityQueue doesn't support removal
        # In production, would use a different data structure

        # Check if running
        execution = self._running.pop(execution_id, None)
        if execution:
            execution.cancel()
            self._completed.append(execution)

            # Call handler if set
            handler = self._handlers.get("cancel")
            if handler:
                try:
                    if asyncio.iscoroutinefunction(handler):
                        await handler(execution)
                    else:
                        handler(execution)
                except Exception as e:
                    logger.error(
                        "cancel_handler_error",
                        execution_id=execution_id,
                        error=str(e),
                    )

            logger.info(
                "execution_cancelled",
                execution_id=execution_id,
            )

    def get_running(self) -> list[ScannerExecution]:
        """Get running executions.

        Returns:
            List of running executions.
        """
        return list(self._running.values())

    def get_completed(self) -> list[ScannerExecution]:
        """Get completed executions.

        Returns:
            List of completed executions.
        """
        return self._completed.copy()

    def get_status(self) -> dict[str, Any]:
        """Get scheduler status.

        Returns:
            Status dictionary.
        """
        return {
            "queue_size": self.queue_size,
            "running_count": self.running_count,
            "completed_count": len(self._completed),
            "max_concurrent": self._max_concurrent,
            "available_slots": self.available_slots,
            "is_running": self._running_flag,
        }
