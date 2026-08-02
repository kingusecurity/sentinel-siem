"""Assessment Service for Sentinel SIEM.

Core service for assessment management.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import structlog
from sqlalchemy import select, update, delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.assessment.models.assessment import (
    Assessment,
    AssessmentState,
    AssessmentPriority,
    AssessmentType,
)
from app.assessment.models.target import AssessmentTarget, TargetStatus
from app.assessment.models.profile import AssessmentProfile
from app.assessment.models.progress import AssessmentProgress
from app.assessment.models.summary import AssessmentSummary

logger = structlog.get_logger()


class AssessmentService:
    """Assessment management service.

    Provides CRUD operations and state management for assessments.

    Example:
        service = AssessmentService(session)
        assessment = await service.create_assessment(data)
        await service.update_state(assessment.id, AssessmentState.QUEUED)
    """

    def __init__(self, session: AsyncSession) -> None:
        """Initialize service.

        Args:
            session: Database session.
        """
        self._session = session

    async def get_assessment(self, assessment_id: uuid.UUID) -> Assessment | None:
        """Get assessment by ID.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Assessment or None.
        """
        query = select(Assessment).where(Assessment.id == assessment_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_assessments(
        self,
        organization_id: uuid.UUID,
        state: AssessmentState | None = None,
        assessment_type: AssessmentType | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Assessment]:
        """Get assessments for organization.

        Args:
            organization_id: Organization ID.
            state: Filter by state.
            assessment_type: Filter by type.
            limit: Maximum results.
            offset: Results offset.

        Returns:
            List of assessments.
        """
        query = select(Assessment).where(
            Assessment.organization_id == organization_id
        )

        if state:
            query = query.where(Assessment.state == state)
        if assessment_type:
            query = query.where(Assessment.assessment_type == assessment_type)

        query = query.order_by(Assessment.created_at.desc())
        query = query.limit(limit).offset(offset)

        result = await self._session.execute(query)
        return list(result.scalars().all())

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
        assessment = Assessment(
            name=data["name"],
            description=data.get("description"),
            assessment_type=data.get("assessment_type", AssessmentType.CUSTOM),
            priority=data.get("priority", AssessmentPriority.NORMAL),
            organization_id=data["organization_id"],
            profile_id=data.get("profile_id"),
            created_by=created_by,
            scheduled_at=data.get("scheduled_at"),
            metadata=data.get("metadata"),
            tags=data.get("tags"),
            config=data.get("config"),
        )

        self._session.add(assessment)

        # Create progress tracker
        progress = AssessmentProgress(
            assessment_id=assessment.id,
            started_at=None,
        )
        self._session.add(progress)

        # Create summary
        summary = AssessmentSummary(
            assessment_id=assessment.id,
            generated_at=None,
        )
        self._session.add(summary)

        await self._session.flush()

        logger.info(
            "assessment_created",
            assessment_id=str(assessment.id),
            name=assessment.name,
            organization_id=str(assessment.organization_id),
        )

        return assessment

    async def update_assessment(
        self,
        assessment_id: uuid.UUID,
        data: dict[str, Any],
    ) -> Assessment | None:
        """Update assessment.

        Args:
            assessment_id: Assessment ID.
            data: Update data.

        Returns:
            Updated assessment or None.
        """
        assessment = await self.get_assessment(assessment_id)
        if not assessment:
            return None

        for key, value in data.items():
            if hasattr(assessment, key) and value is not None:
                setattr(assessment, key, value)

        await self._session.flush()

        logger.info(
            "assessment_updated",
            assessment_id=str(assessment_id),
        )

        return assessment

    async def update_state(
        self,
        assessment_id: uuid.UUID,
        new_state: AssessmentState,
        reason: str | None = None,
    ) -> Assessment:
        """Update assessment state.

        Args:
            assessment_id: Assessment ID.
            new_state: New state.
            reason: State change reason.

        Returns:
            Updated assessment.

        Raises:
            ValueError: If state transition is invalid.
        """
        assessment = await self.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        if not assessment.can_transition(new_state):
            raise ValueError(
                f"Invalid state transition: {assessment.state} -> {new_state}"
            )

        old_state = assessment.state
        assessment.state = new_state

        # Update timestamps based on state
        now = datetime.now(timezone.utc)
        if new_state == AssessmentState.RUNNING and assessment.started_at is None:
            assessment.started_at = now
        elif new_state == AssessmentState.COMPLETED:
            assessment.completed_at = now
        elif new_state == AssessmentState.CANCELLED:
            assessment.cancelled_at = now
        elif new_state == AssessmentState.FAILED:
            assessment.failure_reason = reason

        await self._session.flush()

        logger.info(
            "assessment_state_changed",
            assessment_id=str(assessment_id),
            old_state=old_state,
            new_state=new_state,
            reason=reason,
        )

        return assessment

    async def add_target(
        self,
        assessment_id: uuid.UUID,
        target_data: dict[str, Any],
    ) -> AssessmentTarget:
        """Add target to assessment.

        Args:
            assessment_id: Assessment ID.
            target_data: Target data.

        Returns:
            Created target.
        """
        target = AssessmentTarget(
            assessment_id=assessment_id,
            name=target_data["name"],
            target_type=target_data["target_type"],
            address=target_data["address"],
            port_range=target_data.get("port_range"),
            metadata=target_data.get("metadata"),
            config=target_data.get("config"),
            priority=target_data.get("priority", 0),
            group=target_data.get("group"),
        )

        self._session.add(target)

        # Update progress total
        progress_query = select(AssessmentProgress).where(
            AssessmentProgress.assessment_id == assessment_id
        )
        result = await self._session.execute(progress_query)
        progress = result.scalar_one_or_none()
        if progress:
            progress.total_targets += 1

        await self._session.flush()

        logger.info(
            "target_added",
            assessment_id=str(assessment_id),
            target_id=str(target.id),
            target_type=target.target_type,
        )

        return target

    async def get_targets(
        self,
        assessment_id: uuid.UUID,
        status: TargetStatus | None = None,
    ) -> list[AssessmentTarget]:
        """Get targets for assessment.

        Args:
            assessment_id: Assessment ID.
            status: Filter by status.

        Returns:
            List of targets.
        """
        query = select(AssessmentTarget).where(
            AssessmentTarget.assessment_id == assessment_id
        )

        if status:
            query = query.where(AssessmentTarget.status == status)

        query = query.order_by(AssessmentTarget.priority.desc())

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def delete_assessment(self, assessment_id: uuid.UUID) -> bool:
        """Delete assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            True if deleted.
        """
        assessment = await self.get_assessment(assessment_id)
        if not assessment:
            return False

        if assessment.state not in {
            AssessmentState.DRAFT,
            AssessmentState.CANCELLED,
        }:
            raise ValueError("Can only delete draft or cancelled assessments")

        await self._session.delete(assessment)
        await self._session.flush()

        logger.info(
            "assessment_deleted",
            assessment_id=str(assessment_id),
        )

        return True

    async def archive_assessment(self, assessment_id: uuid.UUID) -> Assessment:
        """Archive completed assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            Archived assessment.

        Raises:
            ValueError: If assessment cannot be archived.
        """
        assessment = await self.get_assessment(assessment_id)
        if not assessment:
            raise ValueError(f"Assessment not found: {assessment_id}")

        if assessment.state != AssessmentState.COMPLETED:
            raise ValueError("Only completed assessments can be archived")

        assessment.state = AssessmentState.ARCHIVED
        await self._session.flush()

        logger.info(
            "assessment_archived",
            assessment_id=str(assessment_id),
        )

        return assessment
