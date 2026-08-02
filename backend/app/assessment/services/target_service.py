"""Target Service for Sentinel SIEM.

Service for assessment target management.
"""

from __future__ import annotations

import uuid
from typing import Any

import structlog
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.assessment.models.target import (
    AssessmentTarget,
    TargetType,
    TargetStatus,
)
from app.assessment.models.progress import AssessmentProgress

logger = structlog.get_logger()


class TargetService:
    """Target management service.

    Provides operations for managing assessment targets.

    Example:
        service = TargetService(session)
        target = await service.create_target(assessment_id, data)
        await service.update_status(target.id, TargetStatus.VALID)
    """

    def __init__(self, session: AsyncSession) -> None:
        """Initialize service.

        Args:
            session: Database session.
        """
        self._session = session

    async def get_target(self, target_id: uuid.UUID) -> AssessmentTarget | None:
        """Get target by ID.

        Args:
            target_id: Target ID.

        Returns:
            Target or None.
        """
        query = select(AssessmentTarget).where(AssessmentTarget.id == target_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_targets_by_assessment(
        self,
        assessment_id: uuid.UUID,
        status: TargetStatus | None = None,
        group: str | None = None,
    ) -> list[AssessmentTarget]:
        """Get targets for an assessment.

        Args:
            assessment_id: Assessment ID.
            status: Filter by status.
            group: Filter by group.

        Returns:
            List of targets.
        """
        query = select(AssessmentTarget).where(
            AssessmentTarget.assessment_id == assessment_id
        )

        if status:
            query = query.where(AssessmentTarget.status == status)
        if group:
            query = query.where(AssessmentTarget.group == group)

        query = query.order_by(AssessmentTarget.priority.desc())

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def create_target(
        self,
        assessment_id: uuid.UUID,
        data: dict[str, Any],
    ) -> AssessmentTarget:
        """Create new target.

        Args:
            assessment_id: Assessment ID.
            data: Target data.

        Returns:
            Created target.
        """
        target = AssessmentTarget(
            assessment_id=assessment_id,
            name=data["name"],
            target_type=data["target_type"],
            address=data["address"],
            port_range=data.get("port_range"),
            metadata=data.get("metadata"),
            config=data.get("config"),
            priority=data.get("priority", 0),
            group=data.get("group"),
        )

        self._session.add(target)
        await self._session.flush()

        # Update progress
        await self._update_progress_total(assessment_id)

        logger.info(
            "target_created",
            target_id=str(target.id),
            assessment_id=str(assessment_id),
            target_type=target.target_type,
        )

        return target

    async def create_targets_batch(
        self,
        assessment_id: uuid.UUID,
        targets_data: list[dict[str, Any]],
    ) -> list[AssessmentTarget]:
        """Create multiple targets.

        Args:
            assessment_id: Assessment ID.
            targets_data: List of target data.

        Returns:
            List of created targets.
        """
        targets = []
        for data in targets_data:
            target = await self.create_target(assessment_id, data)
            targets.append(target)

        return targets

    async def update_target(
        self,
        target_id: uuid.UUID,
        data: dict[str, Any],
    ) -> AssessmentTarget | None:
        """Update target.

        Args:
            target_id: Target ID.
            data: Update data.

        Returns:
            Updated target or None.
        """
        target = await self.get_target(target_id)
        if not target:
            return None

        for key, value in data.items():
            if hasattr(target, key) and value is not None:
                setattr(target, key, value)

        await self._session.flush()

        logger.info(
            "target_updated",
            target_id=str(target_id),
        )

        return target

    async def update_status(
        self,
        target_id: uuid.UUID,
        status: TargetStatus,
        error_message: str | None = None,
    ) -> AssessmentTarget:
        """Update target status.

        Args:
            target_id: Target ID.
            status: New status.
            error_message: Error message if failed.

        Returns:
            Updated target.

        Raises:
            ValueError: If target not found.
        """
        target = await self.get_target(target_id)
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        old_status = target.status
        target.status = status

        if status == TargetStatus.FAILED and error_message:
            target.error_message = error_message

        await self._session.flush()

        # Update progress
        await self._update_progress_counts(target.assessment_id)

        logger.info(
            "target_status_changed",
            target_id=str(target_id),
            old_status=old_status,
            new_status=status,
        )

        return target

    async def validate_target(
        self,
        target_id: uuid.UUID,
        validation_result: dict[str, Any],
    ) -> AssessmentTarget:
        """Store validation result for target.

        Args:
            target_id: Target ID.
            validation_result: Validation result.

        Returns:
            Updated target.
        """
        target = await self.get_target(target_id)
        if not target:
            raise ValueError(f"Target not found: {target_id}")

        target.validation_result = validation_result
        if validation_result.get("is_valid"):
            target.status = TargetStatus.VALID
        else:
            target.status = TargetStatus.INVALID

        await self._session.flush()

        logger.info(
            "target_validated",
            target_id=str(target_id),
            is_valid=validation_result.get("is_valid"),
        )

        return target

    async def delete_target(self, target_id: uuid.UUID) -> bool:
        """Delete target.

        Args:
            target_id: Target ID.

        Returns:
            True if deleted.
        """
        target = await self.get_target(target_id)
        if not target:
            return False

        assessment_id = target.assessment_id
        await self._session.delete(target)
        await self._session.flush()

        # Update progress
        await self._update_progress_total(assessment_id)

        logger.info(
            "target_deleted",
            target_id=str(target_id),
        )

        return True

    async def _update_progress_total(self, assessment_id: uuid.UUID) -> None:
        """Update progress total targets count.

        Args:
            assessment_id: Assessment ID.
        """
        query = select(AssessmentProgress).where(
            AssessmentProgress.assessment_id == assessment_id
        )
        result = await self._session.execute(query)
        progress = result.scalar_one_or_none()

        if progress:
            targets_query = select(AssessmentTarget).where(
                AssessmentTarget.assessment_id == assessment_id
            )
            targets_result = await self._session.execute(targets_query)
            targets = targets_result.scalars().all()
            progress.total_targets = len(targets)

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

        if progress:
            # Count completed
            completed_query = select(AssessmentTarget).where(
                AssessmentTarget.assessment_id == assessment_id,
                AssessmentTarget.status == TargetStatus.COMPLETED,
            )
            completed_result = await self._session.execute(completed_query)
            progress.completed_targets = len(completed_result.scalars().all())

            # Count failed
            failed_query = select(AssessmentTarget).where(
                AssessmentTarget.assessment_id == assessment_id,
                AssessmentTarget.status == TargetStatus.FAILED,
            )
            failed_result = await self._session.execute(failed_query)
            progress.failed_targets = len(failed_result.scalars().all())

            # Update overall progress
            progress.update_overall_progress()
