"""Orchestrator for Sentinel SIEM.

Main assessment orchestrator coordinating all engine components.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import structlog

from app.assessment.engine.state_machine import AssessmentStateMachine, InvalidTransitionError
from app.assessment.engine.lifecycle import AssessmentLifecycle
from app.assessment.engine.planner import ExecutionPlanner
from app.assessment.engine.dispatcher import ExecutionDispatcher
from app.assessment.engine.coordinator import ExecutionCoordinator
from app.assessment.models.assessment import Assessment, AssessmentState
from app.assessment.models.target import AssessmentTarget, TargetStatus
from app.assessment.models.execution import AssessmentExecution, ExecutionState
from app.assessment.services.assessment_service import AssessmentService
from app.assessment.services.target_service import TargetService
from app.assessment.services.execution_service import ExecutionService
from app.assessment.events.publisher import AssessmentEventPublisher

logger = structlog.get_logger()


class AssessmentOrchestrator:
    """Main assessment orchestrator.

    Coordinates the entire assessment lifecycle.

    Example:
        orchestrator = AssessmentOrchestrator(
            assessment_service=assessment_service,
            target_service=target_service,
            execution_service=execution_service,
            event_publisher=event_publisher,
        )
        await orchestrator.start_assessment(assessment_id)
    """

    def __init__(
        self,
        assessment_service: AssessmentService,
        target_service: TargetService,
        execution_service: ExecutionService,
        event_publisher: AssessmentEventPublisher | None = None,
    ) -> None:
        """Initialize orchestrator.

        Args:
            assessment_service: Assessment service.
            target_service: Target service.
            execution_service: Execution service.
            event_publisher: Event publisher.
        """
        self._assessment_service = assessment_service
        self._target_service = target_service
        self._execution_service = execution_service
        self._event_publisher = event_publisher

        # Engine components
        self._state_machine = AssessmentStateMachine()
        self._lifecycle = AssessmentLifecycle(self._state_machine)
        self._planner = ExecutionPlanner()
        self._dispatcher = ExecutionDispatcher(self._execution_service)
        self._coordinator = ExecutionCoordinator(self._execution_service)

    async def create_assessment(
        self,
        data: dict[str, Any],
        created_by: uuid.UUID,
    ) -> Assessment:
        """Create new assessment.

        Args:
            data: Assessment data.
            created_by: User ID.

        Returns:
            Created assessment.
        """
        assessment = await self._assessment_service.create_assessment(data, created_by)

        # Add targets if provided
        targets_data = data.get("targets", [])
        for target_data in targets_data:
            await self._target_service.create_target(assessment.id, target_data)

        # Publish event
        if self._event_publisher:
            await self._event_publisher.publish_created(assessment)

        return assessment

    async def start_assessment(self, assessment_id: uuid.UUID) -> Assessment:
        """Start assessment execution.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.

        Raises:
            ValueError: If assessment cannot be started.
        """
        assessment = await self._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        # Transition to queued
        await self._lifecycle.transition_to_queued(assessment)

        # Validate targets
        targets = await self._target_service.get_targets_by_assessment(assessment_id)
        if not targets:
            await self._lifecycle.transition_to_failed(assessment, "No targets defined")
            return assessment

        # Transition to planning
        await self._lifecycle.transition_to_planning(assessment)

        # Create execution plan
        plan = await self._planner.create_plan(assessment, targets)

        # Create executions
        executions = await self._planner.create_executions(assessment, plan)

        # Transition to running
        await self._lifecycle.transition_to_running(assessment)

        # Dispatch executions
        await self._dispatcher.dispatch_batch(executions)

        # Publish event
        if self._event_publisher:
            await self._event_publisher.publish_started(assessment)

        return assessment

    async def pause_assessment(self, assessment_id: uuid.UUID) -> Assessment:
        """Pause running assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        assessment = await self._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        # Pause running executions
        running_executions = await self._execution_service.get_executions_by_assessment(
            assessment_id, state=ExecutionState.RUNNING
        )
        for execution in running_executions:
            await self._dispatcher.pause_execution(execution.id)

        # Transition state
        await self._lifecycle.transition_to_paused(assessment)

        # Publish event
        if self._event_publisher:
            await self._event_publisher.publish_paused(assessment)

        return assessment

    async def resume_assessment(self, assessment_id: uuid.UUID) -> Assessment:
        """Resume paused assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        assessment = await self._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        # Resume paused executions
        paused_executions = await self._execution_service.get_executions_by_assessment(
            assessment_id, state=ExecutionState.PAUSED
        )
        for execution in paused_executions:
            await self._dispatcher.resume_execution(execution.id)

        # Transition state
        await self._lifecycle.transition_to_running(assessment)

        # Publish event
        if self._event_publisher:
            await self._event_publisher.publish_resumed(assessment)

        return assessment

    async def cancel_assessment(self, assessment_id: uuid.UUID) -> Assessment:
        """Cancel assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        assessment = await self._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        # Cancel running executions
        active_executions = await self._execution_service.get_executions_by_assessment(
            assessment_id
        )
        for execution in active_executions:
            if execution.state in {ExecutionState.RUNNING, ExecutionState.QUEUED, ExecutionState.PENDING}:
                await self._dispatcher.cancel_execution(execution.id)

        # Transition state
        await self._lifecycle.transition_to_cancelled(assessment)

        # Publish event
        if self._event_publisher:
            await self._event_publisher.publish_cancelled(assessment)

        return assessment

    async def complete_assessment(self, assessment_id: uuid.UUID) -> Assessment:
        """Complete assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        assessment = await self._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        # Transition state
        await self._lifecycle.transition_to_completed(assessment)

        # Publish event
        if self._event_publisher:
            await self._event_publisher.publish_completed(assessment)

        return assessment

    async def handle_execution_completed(
        self,
        execution_id: uuid.UUID,
        result: dict[str, Any] | None = None,
    ) -> None:
        """Handle execution completion.

        Args:
            execution_id: Execution ID.
            result: Execution result.
        """
        execution = await self._execution_service.get_execution(execution_id)
        if not execution:
            return

        # Mark execution complete
        await self._execution_service.complete_execution(execution_id, result)

        # Check if all executions complete
        assessment_id = execution.assessment_id
        all_executions = await self._execution_service.get_executions_by_assessment(assessment_id)

        all_complete = all(
            e.state in {ExecutionState.COMPLETED, ExecutionState.FAILED, ExecutionState.CANCELLED}
            for e in all_executions
        )

        if all_complete:
            # Check if any failed
            failed = any(e.state == ExecutionState.FAILED for e in all_executions)

            assessment = await self._assessment_service.get_assessment(assessment_id)
            if assessment:
                if failed:
                    await self._lifecycle.transition_to_failed(assessment, "One or more executions failed")
                else:
                    await self._lifecycle.transition_to_completed(assessment)

    async def handle_execution_failed(
        self,
        execution_id: uuid.UUID,
        error_message: str,
    ) -> None:
        """Handle execution failure.

        Args:
            execution_id: Execution ID.
            error_message: Error message.
        """
        execution = await self._execution_service.get_execution(execution_id)
        if not execution:
            return

        # Mark execution failed
        await self._execution_service.fail_execution(execution_id, error_message)

        # Check if should retry
        if execution.can_retry:
            new_execution = await self._execution_service.retry_execution(execution_id)
            await self._dispatcher.dispatch_single(new_execution)
        else:
            # Check if all executions complete
            assessment_id = execution.assessment_id
            all_executions = await self._execution_service.get_executions_by_assessment(assessment_id)

            all_complete = all(
                e.state in {ExecutionState.COMPLETED, ExecutionState.FAILED, ExecutionState.CANCELLED}
                for e in all_executions
            )

            if all_complete:
                assessment = await self._assessment_service.get_assessment(assessment_id)
                if assessment:
                    await self._lifecycle.transition_to_failed(assessment, error_message)

    async def get_assessment_status(
        self,
        assessment_id: uuid.UUID,
    ) -> dict[str, Any]:
        """Get comprehensive assessment status.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Status dictionary.
        """
        assessment = await self._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        targets = await self._target_service.get_targets_by_assessment(assessment_id)
        executions = await self._execution_service.get_executions_by_assessment(assessment_id)

        return {
            "assessment": assessment.to_dict(),
            "targets": [t.to_dict() for t in targets],
            "executions": [e.to_dict() for e in executions],
            "valid_transitions": [s.value for s in assessment.get_valid_transitions()],
        }
