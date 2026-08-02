"""Pause Workflow for Sentinel SIEM.

Assessment pause workflow.
"""

from __future__ import annotations

import uuid

import structlog

from app.assessment.engine.orchestrator import AssessmentOrchestrator
from app.assessment.models.assessment import Assessment

logger = structlog.get_logger()


class PauseAssessmentWorkflow:
    """Pause assessment workflow.

    Handles the pause of an assessment.

    Example:
        workflow = PauseAssessmentWorkflow(orchestrator)
        assessment = await workflow.execute(assessment_id)
    """

    def __init__(self, orchestrator: AssessmentOrchestrator) -> None:
        """Initialize workflow.

        Args:
            orchestrator: Assessment orchestrator.
        """
        self._orchestrator = orchestrator

    async def execute(self, assessment_id: uuid.UUID) -> Assessment:
        """Execute pause workflow.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        logger.info(
            "pause_workflow_started",
            assessment_id=str(assessment_id),
        )

        # Validate assessment can be paused
        await self._validate_can_pause(assessment_id)

        # Pause assessment
        assessment = await self._orchestrator.pause_assessment(assessment_id)

        logger.info(
            "pause_workflow_completed",
            assessment_id=str(assessment_id),
            state=assessment.state,
        )

        return assessment

    async def _validate_can_pause(self, assessment_id: uuid.UUID) -> None:
        """Validate assessment can be paused.

        Args:
            assessment_id: Assessment ID.

        Raises:
            ValueError: If cannot pause.
        """
        assessment = await self._orchestrator._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        if not assessment.can_transition("paused"):
            raise ValueError(f"Assessment cannot be paused from state: {assessment.state}")
