"""Coordinator for Sentinel SIEM.

Execution coordination and monitoring.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import structlog

from app.assessment.services.execution_service import ExecutionService
from app.assessment.models.execution import AssessmentExecution, ExecutionState

logger = structlog.get_logger()


class ExecutionCoordinator:
    """Execution coordinator.

    Coordinates and monitors execution progress.

    Example:
        coordinator = ExecutionCoordinator(execution_service)
        status = await coordinator.get_coordination_status(assessment_id)
    """

    def __init__(self, execution_service: ExecutionService) -> None:
        """Initialize coordinator.

        Args:
            execution_service: Execution service.
        """
        self._execution_service = execution_service

    async def get_coordination_status(
        self,
        assessment_id: uuid.UUID,
    ) -> dict[str, Any]:
        """Get coordination status for assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Coordination status.
        """
        executions = await self._execution_service.get_executions_by_assessment(assessment_id)

        # Categorize executions
        running = [e for e in executions if e.state == ExecutionState.RUNNING]
        queued = [e for e in executions if e.state == ExecutionState.QUEUED]
        completed = [e for e in executions if e.state == ExecutionState.COMPLETED]
        failed = [e for e in executions if e.state == ExecutionState.FAILED]
        paused = [e for e in executions if e.state == ExecutionState.PAUSED]

        # Calculate progress
        total = len(executions)
        completed_count = len(completed) + len(failed)
        progress = (completed_count / total * 100) if total > 0 else 0

        return {
            "assessment_id": str(assessment_id),
            "total_executions": total,
            "running": len(running),
            "queued": len(queued),
            "completed": len(completed),
            "failed": len(failed),
            "paused": len(paused),
            "progress": progress,
            "running_executions": [e.to_dict() for e in running],
            "failed_executions": [e.to_dict() for e in failed],
        }

    async def get_bottlenecks(
        self,
        assessment_id: uuid.UUID,
    ) -> list[dict[str, Any]]:
        """Identify execution bottlenecks.

        Args:
            assessment_id: Assessment ID.

        Returns:
            List of bottlenecks.
        """
        executions = await self._execution_service.get_executions_by_assessment(assessment_id)
        bottlenecks = []

        for execution in executions:
            if execution.state == ExecutionState.RUNNING:
                # Check if running too long
                if execution.started_at:
                    elapsed = (datetime.now(timezone.utc) - execution.started_at).total_seconds()
                    # If running more than 30 minutes, flag as potential bottleneck
                    if elapsed > 1800:
                        bottlenecks.append({
                            "execution_id": str(execution.id),
                            "scanner_type": execution.scanner_type,
                            "elapsed_seconds": int(elapsed),
                            "progress": execution.progress,
                            "type": "long_running",
                        })

            elif execution.state == ExecutionState.FAILED:
                bottlenecks.append({
                    "execution_id": str(execution.id),
                    "scanner_type": execution.scanner_type,
                    "error": execution.error_message,
                    "type": "failed",
                })

        return bottlenecks

    async def suggest_optimizations(
        self,
        assessment_id: uuid.UUID,
    ) -> list[str]:
        """Suggest optimization opportunities.

        Args:
            assessment_id: Assessment ID.

        Returns:
            List of suggestions.
        """
        executions = await self._execution_service.get_executions_by_assessment(assessment_id)
        suggestions = []

        # Check for sequential execution that could be parallelized
        running = [e for e in executions if e.state == ExecutionState.RUNNING]
        if len(running) < 3:
            suggestions.append("Consider increasing parallel execution for faster completion")

        # Check for high failure rate
        failed = [e for e in executions if e.state == ExecutionState.FAILED]
        if executions and len(failed) / len(executions) > 0.3:
            suggestions.append("High failure rate detected - check target validity and scanner configuration")

        # Check for slow scanners
        for execution in executions:
            if execution.state == ExecutionState.COMPLETED and execution.duration:
                if execution.duration > 3600:  # More than 1 hour
                    suggestions.append(
                        f"Scanner {execution.scanner_type} took {execution.duration}s - consider optimization"
                    )

        return suggestions

    async def get_execution_timeline(
        self,
        assessment_id: uuid.UUID,
    ) -> list[dict[str, Any]]:
        """Get execution timeline.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Timeline events.
        """
        executions = await self._execution_service.get_executions_by_assessment(assessment_id)

        timeline = []
        for execution in executions:
            if execution.started_at:
                timeline.append({
                    "execution_id": str(execution.id),
                    "scanner_type": execution.scanner_type,
                    "event": "started",
                    "timestamp": execution.started_at.isoformat(),
                })

            if execution.completed_at:
                event = "completed" if execution.state == ExecutionState.COMPLETED else "failed"
                timeline.append({
                    "execution_id": str(execution.id),
                    "scanner_type": execution.scanner_type,
                    "event": event,
                    "timestamp": execution.completed_at.isoformat(),
                })

        # Sort by timestamp
        timeline.sort(key=lambda x: x["timestamp"])

        return timeline
