"""Lifecycle for Sentinel SIEM.

Assessment lifecycle management.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import structlog

from app.assessment.engine.state_machine import AssessmentStateMachine
from app.assessment.models.assessment import Assessment, AssessmentState

logger = structlog.get_logger()


class AssessmentLifecycle:
    """Assessment lifecycle manager.

    Handles state transitions with timestamp updates.

    Example:
        lifecycle = AssessmentLifecycle(state_machine)
        await lifecycle.transition_to_queued(assessment)
    """

    def __init__(self, state_machine: AssessmentStateMachine) -> None:
        """Initialize lifecycle manager.

        Args:
            state_machine: State machine.
        """
        self._state_machine = state_machine

    async def transition_to_queued(self, assessment: Assessment) -> None:
        """Transition to queued state.

        Args:
            assessment: Assessment.
        """
        self._state_machine.transition(
            assessment,
            AssessmentState.QUEUED,
            reason="Assessment queued for execution",
        )

    async def transition_to_planning(self, assessment: Assessment) -> None:
        """Transition to planning state.

        Args:
            assessment: Assessment.
        """
        self._state_machine.transition(
            assessment,
            AssessmentState.PLANNING,
            reason="Creating execution plan",
        )

    async def transition_to_running(self, assessment: Assessment) -> None:
        """Transition to running state.

        Args:
            assessment: Assessment.
        """
        now = datetime.now(timezone.utc)

        self._state_machine.transition(
            assessment,
            AssessmentState.RUNNING,
            reason="Assessment execution started",
        )

        # Set start time if not set
        if assessment.started_at is None:
            assessment.started_at = now

    async def transition_to_paused(self, assessment: Assessment) -> None:
        """Transition to paused state.

        Args:
            assessment: Assessment.
        """
        self._state_machine.transition(
            assessment,
            AssessmentState.PAUSED,
            reason="Assessment paused by user",
        )

    async def transition_to_completed(self, assessment: Assessment) -> None:
        """Transition to completed state.

        Args:
            assessment: Assessment.
        """
        now = datetime.now(timezone.utc)

        self._state_machine.transition(
            assessment,
            AssessmentState.COMPLETED,
            reason="Assessment completed successfully",
        )

        # Set completion time
        assessment.completed_at = now

        # Calculate duration
        if assessment.started_at:
            assessment.duration = int(
                (now - assessment.started_at).total_seconds()
            )

    async def transition_to_cancelled(self, assessment: Assessment) -> None:
        """Transition to cancelled state.

        Args:
            assessment: Assessment.
        """
        now = datetime.now(timezone.utc)

        self._state_machine.transition(
            assessment,
            AssessmentState.CANCELLED,
            reason="Assessment cancelled by user",
        )

        # Set cancellation time
        assessment.cancelled_at = now

    async def transition_to_failed(
        self,
        assessment: Assessment,
        reason: str,
    ) -> None:
        """Transition to failed state.

        Args:
            assessment: Assessment.
            reason: Failure reason.
        """
        self._state_machine.transition(
            assessment,
            AssessmentState.FAILED,
            reason=reason,
        )

        # Set failure reason
        assessment.failure_reason = reason

        # Increment error count
        assessment.error_count += 1

    async def transition_to_archived(self, assessment: Assessment) -> None:
        """Transition to archived state.

        Args:
            assessment: Assessment.
        """
        self._state_machine.transition(
            assessment,
            AssessmentState.ARCHIVED,
            reason="Assessment archived",
        )

    def get_lifecycle_info(self, assessment: Assessment) -> dict[str, Any]:
        """Get lifecycle information for assessment.

        Args:
            assessment: Assessment.

        Returns:
            Lifecycle information.
        """
        return {
            "current_state": assessment.state,
            "valid_transitions": [s.value for s in assessment.get_valid_transitions()],
            "is_terminal": assessment.is_terminal,
            "duration": assessment.duration,
            "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
            "completed_at": assessment.completed_at.isoformat() if assessment.completed_at else None,
            "cancelled_at": assessment.cancelled_at.isoformat() if assessment.cancelled_at else None,
            "failure_reason": assessment.failure_reason,
        }
