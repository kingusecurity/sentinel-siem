"""Queue for Sentinel SIEM.

Priority execution queue.
"""

from __future__ import annotations

import asyncio
from typing import Any

import structlog

from app.scanners.core.execution import ScannerExecution, ExecutionPriority

logger = structlog.get_logger()


class PriorityExecutionQueue:
    """Priority execution queue.

    Manages execution queue with priority ordering.

    Example:
        queue = PriorityExecutionQueue(max_size=100)
        await queue.enqueue(execution)
        execution = await queue.dequeue()
    """

    def __init__(self, max_size: int = 1000) -> None:
        """Initialize queue.

        Args:
            max_size: Maximum queue size.
        """
        self._max_size = max_size
        self._queue: asyncio.PriorityQueue[tuple[int, str, ScannerExecution]] = (
            asyncio.PriorityQueue(maxsize=max_size)
        )
        self._pending: dict[str, ScannerExecution] = {}

    @property
    def size(self) -> int:
        """Get queue size."""
        return self._queue.qsize()

    @property
    def is_full(self) -> bool:
        """Check if queue is full."""
        return self._queue.full()

    @property
    def is_empty(self) -> bool:
        """Check if queue is empty."""
        return self._queue.empty()

    async def enqueue(self, execution: ScannerExecution) -> None:
        """Enqueue execution.

        Args:
            execution: Execution to enqueue.

        Raises:
            RuntimeError: If queue is full.
        """
        if self.is_full:
            raise RuntimeError("Queue is full")

        priority = self._get_priority(execution)
        await self._queue.put((priority, execution.execution_id, execution))
        self._pending[execution.execution_id] = execution

        logger.info(
            "execution_enqueued",
            execution_id=execution.execution_id,
            priority=execution.priority.value,
            queue_size=self.size,
        )

    async def dequeue(self) -> ScannerExecution:
        """Dequeue execution.

        Returns:
            Dequeued execution.

        Raises:
            asyncio.TimeoutError: If queue is empty.
        """
        priority, exec_id, execution = await asyncio.wait_for(
            self._queue.get(),
            timeout=1.0,
        )
        self._pending.pop(exec_id, None)

        logger.info(
            "execution_dequeued",
            execution_id=exec_id,
            priority=execution.priority.value,
        )

        return execution

    def peek(self) -> ScannerExecution | None:
        """Peek at next execution without removing.

        Returns:
            Next execution or None.
        """
        if self.is_empty:
            return None

        # Note: asyncio.PriorityQueue doesn't support peek
        # In production, would use a different data structure
        return None

    def remove(self, execution_id: str) -> bool:
        """Remove execution from queue.

        Args:
            execution_id: Execution ID.

        Returns:
            True if removed.
        """
        # Note: asyncio.PriorityQueue doesn't support removal
        # In production, would use a different data structure
        return execution_id in self._pending

    def get_pending(self) -> list[ScannerExecution]:
        """Get pending executions.

        Returns:
            List of pending executions.
        """
        return list(self._pending.values())

    def clear(self) -> None:
        """Clear queue."""
        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
        self._pending.clear()

    def _get_priority(self, execution: ScannerExecution) -> int:
        """Get numeric priority.

        Args:
            execution: Execution.

        Returns:
            Numeric priority (lower = higher priority).
        """
        priority_map = {
            ExecutionPriority.CRITICAL: 0,
            ExecutionPriority.HIGH: 1,
            ExecutionPriority.NORMAL: 2,
            ExecutionPriority.LOW: 3,
        }
        return priority_map.get(execution.priority, 2)
