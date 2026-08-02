"""Start Workflow for Sentinel SIEM.

Assessment start workflow.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.assessment.engine.orchestrator import AssessmentOrchestrator
from app.assessment.models.assessment import Assessment

logger = structlog.get_logger()


class StartAssessmentWorkflow:
    """Start assessment workflow.

    Handles the start of an assessment.

    Example:
        workflow = StartAssessmentWorkflow(orchestrator)
        assessment = await workflow.execute(assessment_id)
    """

    def __init__(self, orchestrator: AssessmentOrchestrator) -> None:
        """Initialize workflow.

        Args:
            orchestrator: Assessment orchestrator.
        """
        self._orchestrator = orchestrator

    async def execute(self, assessment_id: uuid.UUID) -> Assessment:
        """Execute start workflow.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Updated assessment.
        """
        logger.info(
            "start_workflow_started",
            assessment_id=str(assessment_id),
        )

        # Validate assessment can be started
        await self._validate_can_start(assessment_id)

        # Start assessment
        assessment = await self._orchestrator.start_assessment(assessment_id)

        logger.info(
            "start_workflow_completed",
            assessment_id=str(assessment_id),
            state=assessment.state,
        )

        return assessment

    async def _validate_can_start(self, assessment_id: uuid.UUID) -> None:
        """Validate assessment can be started.

        Args:
            assessment_id: Assessment ID.

        Raises:
            ValueError: If cannot start.
        """
        assessment = await self._orchestrator._assessment_service.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        if not assessment.can_transition("queued"):
            raise ValueError(f"Assessment cannot be started from state: {assessment.state}")

        # Validate has targets
        targets = await self._orchestrator._target_service.get_targets_by_assessment(assessment_id)
        if not targets:
            raise ValueError("Assessment must have at least one target")
