"""Execution Service for Sentinel SIEM.

Service for assessment execution management.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import structlog
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.assessment.models.execution import (
    AssessmentExecution,
    ExecutionState,
    ExecutionPhase,
)
from app.assessment.models.target import AssessmentTarget, TargetStatus
from app.assessment.models.progress import AssessmentProgress

logger = structlog.get_logger()


class ExecutionService:
    """Execution management service.

    Provides operations for managing assessment executions.

    Example:
        service = ExecutionService(session)
        execution = await service.create_execution(assessment_id, target_id, scanner_type)
        await service.start_execution(execution.id)
    """

    def __init__(self, session: AsyncSession) -> None:
        """Initialize service.

        Args:
            session: Database session.
        """
        self._session = session

    async def get_execution(self, execution_id: uuid.UUID) -> AssessmentExecution | None:
        """Get execution by ID.

        Args:
            execution_id: Execution ID.

        Returns:
            Execution or None.
        """
        query = select(AssessmentExecution).where(AssessmentExecution.id == execution_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_executions_by_assessment(
        self,
        assessment_id: uuid.UUID,
        state: ExecutionState | None = None,
        scanner_type: str | None = None,
    ) -> list[AssessmentExecution]:
        """Get executions for assessment.

        Args:
            assessment_id: Assessment ID.
            state: Filter by state.
            scanner_type: Filter by scanner type.

        Returns:
            List of executions.
        """
        query = select(AssessmentExecution).where(
            AssessmentExecution.assessment_id == assessment_id
        )

        if state:
            query = query.where(AssessmentExecution.state == state)
        if scanner_type:
            query = query.where(AssessmentExecution.scanner_type == scanner_type)

        query = query.order_by(AssessmentExecution.created_at)

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def get_executions_by_target(
        self,
        target_id: uuid.UUID,
        state: ExecutionState | None = None,
    ) -> list[AssessmentExecution]:
        """Get executions for target.

        Args:
            target_id: Target ID.
            state: Filter by state.

        Returns:
            List of executions.
        """
        query = select(AssessmentExecution).where(
            AssessmentExecution.target_id == target_id
        )

        if state:
            query = query.where(AssessmentExecution.state == state)

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def create_execution(
        self,
        assessment_id: uuid.UUID,
        target_id: uuid.UUID,
        scanner_type: str,
        config: dict[str, Any] | None = None,
    ) -> AssessmentExecution:
        """Create new execution.

        Args:
            assessment_id: Assessment ID.
            target_id: Target ID.
            scanner_type: Scanner type.
            config: Scanner configuration.

        Returns:
            Created execution.
        """
        execution = AssessmentExecution(
            assessment_id=assessment_id,
            target_id=target_id,
            scanner_type=scanner_type,
            state=ExecutionState.PENDING,
            config=config,
        )

        self._session.add(execution)
        await self._session.flush()

        # Update progress total
        await self._update_progress_totals(assessment_id)

        logger.info(
            "execution_created",
            execution_id=str(execution.id),
            assessment_id=str(assessment_id),
            target_id=str(target_id),
            scanner_type=scanner_type,
        )

        return execution

    async def create_executions_batch(
        self,
        executions_data: list[dict[str, Any]],
    ) -> list[AssessmentExecution]:
        """Create multiple executions.

        Args:
            executions_data: List of execution data.

        Returns:
            List of created executions.
        """
        executions = []
        for data in executions_data:
            execution = await self.create_execution(
                assessment_id=data["assessment_id"],
                target_id=data["target_id"],
                scanner_type=data["scanner_type"],
                config=data.get("config"),
            )
            executions.append(execution)

        return executions

    async def start_execution(self, execution_id: uuid.UUID) -> AssessmentExecution:
        """Start execution.

        Args:
            execution_id: Execution ID.

        Returns:
            Updated execution.

        Raises:
            ValueError: If execution cannot be started.
        """
        execution = await self.get_execution(execution_id)
        if not execution:
            raise ValueError(f"Execution not found: {execution_id}")

        if execution.state != ExecutionState.PENDING:
            raise ValueError(f"Execution cannot be started from state: {execution.state}")

        execution.state = ExecutionState.RUNNING
        execution.started_at = datetime.now(timezone.utc)
        execution.phase = ExecutionPhase.INITIALIZATION

        # Update target status
        await self._update_target_status(execution.target_id, TargetStatus.RUNNING)

        await self._session.flush()

        logger.info(
            "execution_started",
            execution_id=str(execution_id),
            scanner_type=execution.scanner_type,
        )

        return execution

    async def update_progress(
        self,
        execution_id: uuid.UUID,
        progress: int,
        phase: ExecutionPhase | None = None,
    ) -> AssessmentExecution:
        """Update execution progress.

        Args:
            execution_id: Execution ID.
            progress: Progress percentage (0-100).
            phase: Current phase.

        Returns:
            Updated execution.
        """
        execution = await self.get_execution(execution_id)
        if not execution:
            raise ValueError(f"Execution not found: {execution_id}")

        execution.progress = min(100, max(0, progress))
        if phase:
            execution.phase = phase

        await self._session.flush()

        # Update target progress
        await self._update_target_progress(execution.target_id, progress)

        # Update overall progress
        await self._update_overall_progress(execution.assessment_id)

        return execution

    async def complete_execution(
        self,
        execution_id: uuid.UUID,
        result: dict[str, Any] | None = None,
    ) -> AssessmentExecution:
        """Complete execution successfully.

        Args:
            execution_id: Execution ID.
            result: Execution result.

        Returns:
            Updated execution.
        """
        execution = await self.get_execution(execution_id)
        if not execution:
            raise ValueError(f"Execution not found: {execution_id}")

        execution.state = ExecutionState.COMPLETED
        execution.completed_at = datetime.now(timezone.utc)
        execution.progress = 100
        execution.result = result

        if execution.started_at:
            execution.duration = int(
                (execution.completed_at - execution.started_at).total_seconds()
            )

        # Update target status
        await self._update_target_status(execution.target_id, TargetStatus.COMPLETED)

        # Update progress counts
        await self._update_progress_counts(execution.assessment_id)

        await self._session.flush()

        logger.info(
            "execution_completed",
            execution_id=str(execution_id),
            duration=execution.duration,
        )

        return execution

    async def fail_execution(
        self,
        execution_id: uuid.UUID,
        error_message: str,
        can_retry: bool = True,
    ) -> AssessmentExecution:
        """Fail execution.

        Args:
            execution_id: Execution ID.
            error_message: Error message.
            can_retry: Whether execution can be retried.

        Returns:
            Updated execution.
        """
        execution = await self.get_execution(execution_id)
        if not execution:
            raise ValueError(f"Execution not found: {execution_id}")

        execution.state = ExecutionState.FAILED
        execution.completed_at = datetime.now(timezone.utc)
        execution.error_message = error_message

        if execution.started_at:
            execution.duration = int(
                (execution.completed_at - execution.started_at).total_seconds()
            )

        # Update target status
        await self._update_target_status(
            execution.target_id,
            TargetStatus.FAILED,
            error_message,
        )

        # Update progress counts
        await self._update_progress_counts(execution.assessment_id)

        await self._session.flush()

        logger.info(
            "execution_failed",
            execution_id=str(execution_id),
            error=error_message,
            can_retry=can_retry,
        )

        return execution

    async def retry_execution(self, execution_id: uuid.UUID) -> AssessmentExecution:
        """Retry failed execution.

        Args:
            execution_id: Execution ID.

        Returns:
            New execution for retry.

        Raises:
            ValueError: If cannot retry.
        """
        execution = await self.get_execution(execution_id)
        if not execution:
            raise ValueError(f"Execution not found: {execution_id}")

        if not execution.can_retry:
            raise ValueError("Execution cannot be retried")

        # Create new execution
        new_execution = await self.create_execution(
            assessment_id=execution.assessment_id,
            target_id=execution.target_id,
            scanner_type=execution.scanner_type,
            config=execution.config,
        )

        new_execution.retry_count = execution.retry_count + 1
        new_execution.max_retries = execution.max_retries
        new_execution.worker_id = execution.worker_id

        await self._session.flush()

        logger.info(
            "execution_retried",
            original_id=str(execution_id),
            new_id=str(new_execution.id),
            retry_count=new_execution.retry_count,
        )

        return new_execution

    async def cancel_execution(self, execution_id: uuid.UUID) -> AssessmentExecution:
        """Cancel execution.

        Args:
            execution_id: Execution ID.

        Returns:
            Updated execution.
        """
        execution = await self.get_execution(execution_id)
        if not execution:
            raise ValueError(f"Execution not found: {execution_id}")

        if execution.state in {ExecutionState.COMPLETED, ExecutionState.CANCELLED}:
            raise ValueError(f"Execution cannot be cancelled from state: {execution.state}")

        execution.state = ExecutionState.CANCELLED
        execution.completed_at = datetime.now(timezone.utc)

        if execution.started_at:
            execution.duration = int(
                (execution.completed_at - execution.started_at).total_seconds()
            )

        # Update target status
        await self._update_target_status(execution.target_id, TargetStatus.SKIPPED)

        # Update progress counts
        await self._update_progress_counts(execution.assessment_id)

        await self._session.flush()

        logger.info(
            "execution_cancelled",
            execution_id=str(execution_id),
        )

        return execution

    async def _update_target_status(
        self,
        target_id: uuid.UUID,
        status: TargetStatus,
        error_message: str | None = None,
    ) -> None:
        """Update target status.

        Args:
            target_id: Target ID.
            status: New status.
            error_message: Error message.
        """
        query = select(AssessmentTarget).where(AssessmentTarget.id == target_id)
        result = await self._session.execute(query)
        target = result.scalar_one_or_none()

        if target:
            target.status = status
            if error_message:
                target.error_message = error_message

    async def _update_target_progress(
        self,
        target_id: uuid.UUID,
        progress: int,
    ) -> None:
        """Update target progress in progress tracker.

        Args:
            target_id: Target ID.
            progress: Progress percentage.
        """
        target_query = select(AssessmentTarget).where(AssessmentTarget.id == target_id)
        target_result = await self._session.execute(target_query)
        target = target_result.scalar_one_or_none()

        if target:
            progress_query = select(AssessmentProgress).where(
                AssessmentProgress.assessment_id == target.assessment_id
            )
            progress_result = await self._session.execute(progress_query)
            assessment_progress = progress_result.scalar_one_or_none()

            if assessment_progress:
                assessment_progress.update_target_progress(str(target_id), progress)

    async def _update_overall_progress(self, assessment_id: uuid.UUID) -> None:
        """Update overall assessment progress.

        Args:
            assessment_id: Assessment ID.
        """
        progress_query = select(AssessmentProgress).where(
            AssessmentProgress.assessment_id == assessment_id
        )
        progress_result = await self._session.execute(progress_query)
        progress = progress_result.scalar_one_or_none()

        if not progress:
            return

        # Calculate average of all execution progress
        exec_query = select(AssessmentExecution).where(
            AssessmentExecution.assessment_id == assessment_id
        )
        exec_result = await self._session.execute(exec_query)
        executions = exec_result.scalars().all()

        if executions:
            total_progress = sum(e.progress for e in executions)
            progress.overall_progress = min(100, total_progress // len(executions))

    async def _update_progress_totals(self, assessment_id: uuid.UUID) -> None:
        """Update progress total execution count.

        Args:
            assessment_id: Assessment ID.
        """
        query = select(AssessmentProgress).where(
            AssessmentProgress.assessment_id == assessment_id
        )
        result = await self._session.execute(query)
        progress = result.scalar_one_or_none()

        if progress:
            exec_query = select(AssessmentExecution).where(
                AssessmentExecution.assessment_id == assessment_id
            )
            exec_result = await self._session.execute(exec_query)
            executions = exec_result.scalars().all()
            progress.total_executions = len(executions)

    async def _update_progress_counts(self, assessment_id: uuid.UUID) -> None:
        """Update progress completion counts.

        Args:
            assessment_id: Assessment ID.
        """
        query = select(AssessmentProgress).where(
            AssessmentProgress.assessment_id == assessment_id
        )
        result = await self._session.execute(query)
        progress = result.scalar_one_or_none()

        if not progress:
            return

        # Count completed
        completed_query = select(AssessmentExecution).where(
            AssessmentExecution.assessment_id == assessment_id,
            AssessmentExecution.state == ExecutionState.COMPLETED,
        )
        completed_result = await self._session.execute(completed_query)
        progress.completed_executions = len(completed_result.scalars().all())

        # Count failed
        failed_query = select(AssessmentExecution).where(
            AssessmentExecution.assessment_id == assessment_id,
            AssessmentExecution.state == ExecutionState.FAILED,
        )
        failed_result = await self._session.execute(failed_query)
        progress.failed_executions = len(failed_result.scalars().all())

        # Update overall progress
        progress.update_overall_progress()
