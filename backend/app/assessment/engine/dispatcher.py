"""Dispatcher for Sentinel SIEM.

Execution dispatch management.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.assessment.services.execution_service import ExecutionService
from app.assessment.models.execution import AssessmentExecution, ExecutionState

logger = structlog.get_logger()


class ExecutionDispatcher:
    """Execution dispatcher.

    Manages dispatching of executions to workers.

    Example:
        dispatcher = ExecutionDispatcher(execution_service)
        await dispatcher.dispatch_batch(executions)
    """

    def __init__(self, execution_service: ExecutionService) -> None:
        """Initialize dispatcher.

        Args:
            execution_service: Execution service.
        """
        self._execution_service = execution_service
        self._workers: dict[str, dict[str, Any]] = {}

    async def dispatch_batch(
        self,
        executions_data: list[dict[str, Any]],
    ) -> list[AssessmentExecution]:
        """Dispatch batch of executions.

        Args:
            executions_data: List of execution data.

        Returns:
            List of dispatched executions.
        """
        executions = []

        for data in executions_data:
            execution = await self._execution_service.create_execution(
                assessment_id=data["assessment_id"],
                target_id=data["target_id"],
                scanner_type=data["scanner_type"],
                config=data.get("config"),
            )
            executions.append(execution)

        # Dispatch all executions
        for execution in executions:
            await self.dispatch_single(execution)

        return executions

    async def dispatch_single(
        self,
        execution: AssessmentExecution,
    ) -> None:
        """Dispatch single execution.

        Args:
            execution: Execution to dispatch.
        """
        # Find available worker
        worker_id = await self._find_available_worker(execution)

        if worker_id:
            # Assign to worker
            execution.worker_id = worker_id
            execution.state = ExecutionState.QUEUED

            # Start execution
            await self._execution_service.start_execution(execution.id)

            logger.info(
                "execution_dispatched",
                execution_id=str(execution.id),
                worker_id=worker_id,
                scanner_type=execution.scanner_type,
            )
        else:
            # No worker available, keep in queue
            logger.warning(
                "no_worker_available",
                execution_id=str(execution.id),
                scanner_type=execution.scanner_type,
            )

    async def pause_execution(self, execution_id: uuid.UUID) -> None:
        """Pause running execution.

        Args:
            execution_id: Execution ID.
        """
        execution = await self._execution_service.get_execution(execution_id)
        if not execution:
            return

        if execution.state == ExecutionState.RUNNING:
            # In a real system, would send pause command to worker
            execution.state = ExecutionState.PAUSED
            await self._execution_service._session.flush()

            logger.info(
                "execution_paused",
                execution_id=str(execution_id),
                worker_id=execution.worker_id,
            )

    async def resume_execution(self, execution_id: uuid.UUID) -> None:
        """Resume paused execution.

        Args:
            execution_id: Execution ID.
        """
        execution = await self._execution_service.get_execution(execution_id)
        if not execution:
            return

        if execution.state == ExecutionState.PAUSED:
            # In a real system, would send resume command to worker
            execution.state = ExecutionState.RUNNING
            await self._execution_service._session.flush()

            logger.info(
                "execution_resumed",
                execution_id=str(execution_id),
                worker_id=execution.worker_id,
            )

    async def cancel_execution(self, execution_id: uuid.UUID) -> None:
        """Cancel execution.

        Args:
            execution_id: Execution ID.
        """
        await self._execution_service.cancel_execution(execution_id)

        logger.info(
            "execution_cancelled",
            execution_id=str(execution_id),
        )

    async def _find_available_worker(
        self,
        execution: AssessmentExecution,
    ) -> str | None:
        """Find available worker for execution.

        Args:
            execution: Execution.

        Returns:
            Worker ID or None.
        """
        # In a real system, would check worker availability
        # and select based on capacity, capabilities, etc.

        # For now, return a mock worker
        return f"worker-{execution.scanner_type}-1"

    def register_worker(
        self,
        worker_id: str,
        capabilities: list[str],
        max_concurrent: int = 10,
    ) -> None:
        """Register a worker.

        Args:
            worker_id: Worker ID.
            capabilities: Scanner types worker can handle.
            max_concurrent: Maximum concurrent executions.
        """
        self._workers[worker_id] = {
            "capabilities": capabilities,
            "max_concurrent": max_concurrent,
            "current_load": 0,
        }

        logger.info(
            "worker_registered",
            worker_id=worker_id,
            capabilities=capabilities,
        )

    def unregister_worker(self, worker_id: str) -> None:
        """Unregister a worker.

        Args:
            worker_id: Worker ID.
        """
        self._workers.pop(worker_id, None)

        logger.info(
            "worker_unregistered",
            worker_id=worker_id,
        )

    def get_worker_status(self) -> dict[str, Any]:
        """Get status of all workers.

        Returns:
            Worker status dictionary.
        """
        return {
            "total_workers": len(self._workers),
            "workers": self._workers.copy(),
        }
