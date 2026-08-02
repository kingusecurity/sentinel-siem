"""Worker for Sentinel SIEM.

Scanner execution worker.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Callable

import structlog

from app.scanners.core.scanner import BaseScanner
from app.scanners.core.context import ScannerContext
from app.scanners.core.execution import ScannerExecution, ExecutionState
from app.scanners.core.result import ScannerResult, ResultStatus
from app.scanners.plugins.sandbox import ScannerSandbox, SandboxConfig

logger = structlog.get_logger()


class ScannerWorker:
    """Scanner worker.

    Executes scanner operations.

    Example:
        worker = ScannerWorker(worker_id="worker-1")
        result = await worker.execute(scanner, context)
    """

    def __init__(
        self,
        worker_id: str,
        sandbox_config: SandboxConfig | None = None,
    ) -> None:
        """Initialize worker.

        Args:
            worker_id: Worker ID.
            sandbox_config: Sandbox configuration.
        """
        self._worker_id = worker_id
        self._sandbox = ScannerSandbox(sandbox_config)
        self._current_execution: ScannerExecution | None = None
        self._handlers: dict[str, Callable[..., Any]] = {}

    @property
    def worker_id(self) -> str:
        """Get worker ID."""
        return self._worker_id

    @property
    def is_busy(self) -> bool:
        """Check if worker is busy."""
        return self._current_execution is not None

    @property
    def current_execution(self) -> ScannerExecution | None:
        """Get current execution."""
        return self._current_execution

    def set_handler(self, event: str, handler: Callable[..., Any]) -> None:
        """Set event handler.

        Args:
            event: Event name.
            handler: Handler function.
        """
        self._handlers[event] = handler

    async def execute(
        self,
        scanner: BaseScanner,
        execution: ScannerExecution,
        context: ScannerContext,
    ) -> ScannerResult:
        """Execute scanner.

        Args:
            scanner: Scanner to execute.
            execution: Execution record.
            context: Execution context.

        Returns:
            Scanner result.
        """
        self._current_execution = execution
        execution.worker_id = self._worker_id

        try:
            # Initialize scanner
            execution.state = ExecutionState.INITIALIZING
            await scanner.initialize(context.config.params)

            # Notify handlers
            await self._notify("start", execution, scanner, context)

            # Execute in sandbox
            execution.start()
            result = await self._sandbox.execute(
                scanner.execute,
                context,
            )

            # Complete execution
            execution.complete(result.to_dict() if hasattr(result, 'to_dict') else None)
            await self._notify("complete", execution, scanner, context, result)

            logger.info(
                "worker_execution_completed",
                worker_id=self._worker_id,
                execution_id=execution.execution_id,
                duration=execution.duration_seconds,
            )

            return result

        except Exception as e:
            # Fail execution
            execution.fail(str(e))
            await self._notify("fail", execution, scanner, context, e)

            logger.error(
                "worker_execution_failed",
                worker_id=self._worker_id,
                execution_id=execution.execution_id,
                error=str(e),
            )

            # Create error result
            return ScannerResult(
                execution_id=execution.execution_id,
                scanner_id=execution.scanner_id,
                status=ResultStatus.FAILED,
                started_at=execution.started_at,
                completed_at=execution.completed_at,
                duration_seconds=execution.duration_seconds,
            )

        finally:
            self._current_execution = None

    async def _notify(
        self,
        event: str,
        execution: ScannerExecution,
        scanner: BaseScanner,
        context: ScannerContext,
        *args: Any,
    ) -> None:
        """Notify handlers.

        Args:
            event: Event name.
            execution: Execution.
            scanner: Scanner.
            context: Context.
            *args: Additional arguments.
        """
        handler = self._handlers.get(event)
        if handler:
            try:
                if asyncio.iscoroutinefunction(handler):
                    await handler(execution, scanner, context, *args)
                else:
                    handler(execution, scanner, context, *args)
            except Exception as e:
                logger.error(
                    "worker_handler_error",
                    worker_id=self._worker_id,
                    event=event,
                    error=str(e),
                )

    def get_status(self) -> dict[str, Any]:
        """Get worker status.

        Returns:
            Status dictionary.
        """
        return {
            "worker_id": self._worker_id,
            "is_busy": self.is_busy,
            "current_execution_id": (
                self._current_execution.execution_id
                if self._current_execution
                else None
            ),
        }


class WorkerPool:
    """Worker pool.

    Manages a pool of scanner workers.

    Example:
        pool = WorkerPool(max_workers=5)
        await pool.start()
        worker = await pool.get_worker()
    """

    def __init__(self, max_workers: int = 5) -> None:
        """Initialize worker pool.

        Args:
            max_workers: Maximum number of workers.
        """
        self._max_workers = max_workers
        self._workers: dict[str, ScannerWorker] = {}
        self._available: asyncio.Queue[str] = asyncio.Queue()

    async def start(self) -> None:
        """Start worker pool."""
        for i in range(self._max_workers):
            worker_id = f"worker-{i}"
            worker = ScannerWorker(worker_id)
            self._workers[worker_id] = worker
            await self._available.put(worker_id)

        logger.info(
            "worker_pool_started",
            max_workers=self._max_workers,
        )

    async def stop(self) -> None:
        """Stop worker pool."""
        # Wait for all workers to finish
        for worker in self._workers.values():
            while worker.is_busy:
                await asyncio.sleep(0.1)

        self._workers.clear()
        logger.info("worker_pool_stopped")

    async def get_worker(self) -> ScannerWorker:
        """Get available worker.

        Returns:
            Available worker.

        Raises:
            RuntimeError: If no workers available.
        """
        worker_id = await self._available.get()
        worker = self._workers.get(worker_id)
        if not worker:
            raise RuntimeError(f"Worker not found: {worker_id}")
        return worker

    async def release_worker(self, worker: ScannerWorker) -> None:
        """Release worker back to pool.

        Args:
            worker: Worker to release.
        """
        await self._available.put(worker.worker_id)

    def get_status(self) -> dict[str, Any]:
        """Get pool status.

        Returns:
            Status dictionary.
        """
        busy_count = sum(1 for w in self._workers.values() if w.is_busy)
        return {
            "max_workers": self._max_workers,
            "total_workers": len(self._workers),
            "busy_workers": busy_count,
            "available_workers": self._max_workers - busy_count,
        }
