"""Complete Workflow for Sentinel SIEM.

Assessment completion workflow.
"""

from __future__ import annotations

import uuid

import structlog

from app.assessment.engine.orchestrator import AssessmentOrchestrator
from app.assessment.models.assessment import Assessment

logger = structlog.get_logger()


class CompleteAssessmentWorkflow:
    """Complete assessment workflow.

    Handles the completion of an assessment.

    Example:
        workflow = CompleteAssessmentWorkflow(orchestrator)
        assessment = await workflow.execute(assessment_id)
    """

    def __init__(self, orchestrator: AssessmentOrchestrator) -> None:
        """Initialize workflow.

        Args:
            orchestrator: Assessment orchestrator.
        """
        self._orchestrator = orchestrator

    async def execute(self, assessment_id: uuid.UUID) -> Assessment:
        """Execute complete workflow.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        logger.info(
            "complete_workflow_started",
            assessment_id=str(assessment_id),
        )

        # Validate assessment can be completed
        await self._validate_can_complete(assessment_id)

        # Complete assessment
        assessment = await self._orchestrator.complete_assessment(assessment_id)

        logger.info(
            "complete_workflow_completed",
            assessment_id=str(assessment_id),
            state=assessment.state,
        )

        return assessment

    async def _validate_can_complete(self, assessment_id: uuid.UUID) -> None:
        """Validate assessment can be completed.

        Args:
            assessment_id: Assessment ID.

        Raises:
            ValueError: If cannot complete.
        """
        assessment = await self._orchestrator._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        if not assessment.can_transition("completed"):
            raise ValueError(f"Assessment cannot be completed from state: {assessment.state}")
