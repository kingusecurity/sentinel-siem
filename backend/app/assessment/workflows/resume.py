"""Resume Workflow for Sentinel SIEM.

Assessment resume workflow.
"""

from __future__ import annotations

import uuid

import structlog

from app.assessment.engine.orchestrator import AssessmentOrchestrator
from app.assessment.models.assessment import Assessment

logger = structlog.get_logger()


class ResumeAssessmentWorkflow:
    """Resume assessment workflow.

    Handles the resume of a paused assessment.

    Example:
        workflow = ResumeAssessmentWorkflow(orchestrator)
        assessment = await workflow.execute(assessment_id)
    """

    def __init__(self, orchestrator: AssessmentOrchestrator) -> None:
        """Initialize workflow.

        Args:
            orchestrator: Assessment orchestrator.
        """
        self._orchestrator = orchestrator

    async def execute(self, assessment_id: uuid.UUID) -> Assessment:
        """Execute resume workflow.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        logger.info(
            "resume_workflow_started",
            assessment_id=str(assessment_id),
        )

        # Validate assessment can be resumed
        await self._validate_can_resume(assessment_id)

        # Resume assessment
        assessment = await self._orchestrator.resume_assessment(assessment_id)

        logger.info(
            "resume_workflow_completed",
            assessment_id=str(assessment_id),
            state=assessment.state,
        )

        return assessment

    async def _validate_can_resume(self, assessment_id: uuid.UUID) -> None:
        """Validate assessment can be resumed.

        Args:
            assessment_id: Assessment ID.

        Raises:
            ValueError: If cannot resume.
        """
        assessment = await self._orchestrator._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        if not assessment.can_transition("running"):
            raise ValueError(f"Assessment cannot be resumed from state: {assessment.state}")
