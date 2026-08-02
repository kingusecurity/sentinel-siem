"""Create Workflow for Sentinel SIEM.

Assessment creation workflow.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog

from app.assessment.engine.orchestrator import AssessmentOrchestrator
from app.assessment.models.assessment import Assessment

logger = structlog.get_logger()


class CreateAssessmentWorkflow:
    """Create assessment workflow.

    Handles the complete creation of an assessment.

    Example:
        workflow = CreateAssessmentWorkflow(orchestrator)
        assessment = await workflow.execute(data, created_by)
    """

    def __init__(self, orchestrator: AssessmentOrchestrator) -> None:
        """Initialize workflow.

        Args:
            orchestrator: Assessment orchestrator.
        """
        self._orchestrator = orchestrator

    async def execute(
        self,
        data: dict[str, Any],
        created_by: uuid.UUID,
    ) -> Assessment:
        """Execute creation workflow.

        Args:
            data: Assessment data.
            created_by: User ID.

        Returns:
            Created assessment.
        """
        logger.info(
            "create_workflow_started",
            name=data.get("name"),
            created_by=str(created_by),
        )

        # Validate input
        await self._validate_input(data)

        # Create assessment
        assessment = await self._orchestrator.create_assessment(data, created_by)

        logger.info(
            "create_workflow_completed",
            assessment_id=str(assessment.id),
        )

        return assessment

    async def _validate_input(self, data: dict[str, Any]) -> None:
        """Validate input data.

        Args:
            data: Input data.

        Raises:
            ValueError: If validation fails.
        """
        if not data.get("name"):
            raise ValueError("Assessment name is required")

        if not data.get("organization_id"):
            raise ValueError("Organization ID is required")

        # Validate targets if provided
        targets = data.get("targets", [])
        for target in targets:
            if not target.get("name"):
                raise ValueError("Target name is required")
            if not target.get("target_type"):
                raise ValueError("Target type is required")
            if not target.get("address"):
                raise ValueError("Target address is required")
