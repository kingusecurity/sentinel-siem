"""Cancel Workflow for Sentinel SIEM.

Assessment cancel workflow.
"""

from __future__ import annotations

import uuid

import structlog

from app.assessment.engine.orchestrator import AssessmentOrchestrator
from app.assessment.models.assessment import Assessment

logger = structlog.get_logger()


class CancelAssessmentWorkflow:
    """Cancel assessment workflow.

    Handles the cancellation of an assessment.

    Example:
        workflow = CancelAssessmentWorkflow(orchestrator)
        assessment = await workflow.execute(assessment_id)
    """

    def __init__(self, orchestrator: AssessmentOrchestrator) -> None:
        """Initialize workflow.

        Args:
            orchestrator: Assessment orchestrator.
        """
        self._orchestrator = orchestrator

    async def execute(self, assessment_id: uuid.UUID) -> Assessment:
        """Execute cancel workflow.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        logger.info(
            "cancel_workflow_started",
            assessment_id=str(assessment_id),
        )

        # Validate assessment can be cancelled
        await self._validate_can_cancel(assessment_id)

        # Cancel assessment
        assessment = await self._orchestrator.cancel_assessment(assessment_id)

        logger.info(
            "cancel_workflow_completed",
            assessment_id=str(assessment_id),
            state=assessment.state,
        )

        return assessment

    async def _validate_can_cancel(self, assessment_id: uuid.UUID) -> None:
        """Validate assessment can be cancelled.

        Args:
            assessment_id: Assessment ID.

        Raises:
            ValueError: If cannot cancel.
        """
        assessment = await self._orchestrator._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        if assessment.is_terminal:
            raise ValueError(f"Assessment cannot be cancelled from state: {assessment.state}")
