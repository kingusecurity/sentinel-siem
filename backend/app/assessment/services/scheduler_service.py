"""Scheduler Service for Sentinel SIEM.

Service for assessment scheduling.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone, timedelta
from typing import Any

import structlog
from sqlalchemy import select, and_
from sqlalchemy.ext.asyncio import AsyncSession

from app.assessment.models.schedule import (
    AssessmentSchedule,
    ScheduleType,
    ScheduleStatus,
)
from app.assessment.models.assessment import Assessment, AssessmentState

logger = structlog.get_logger()


class SchedulerService:
    """Scheduler management service.

    Provides operations for managing assessment schedules.

    Example:
        service = SchedulerService(session)
        schedule = await service.create_schedule(assessment_id, data)
        due_schedules = await service.get_due_schedules()
    """

    def __init__(self, session: AsyncSession) -> None:
        """Initialize service.

        Args:
            session: Database session.
        """
        self._session = session

    async def get_schedule(self, schedule_id: uuid.UUID) -> AssessmentSchedule | None:
        """Get schedule by ID.

        Args:
            schedule_id: Schedule ID.

        Returns:
            Schedule or None.
        """
        query = select(AssessmentSchedule).where(AssessmentSchedule.id == schedule_id)
        result = await self._session.execute(query)
        return result.scalar_one_or_none()

    async def get_schedules_by_assessment(
        self,
        assessment_id: uuid.UUID,
    ) -> list[AssessmentSchedule]:
        """Get schedules for assessment.

        Args:
            assessment_id: Assessment ID.

        Returns:
            List of schedules.
        """
        query = select(AssessmentSchedule).where(
            AssessmentSchedule.assessment_id == assessment_id
        )
        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def get_due_schedules(
        self,
        organization_id: uuid.UUID | None = None,
    ) -> list[AssessmentSchedule]:
        """Get schedules due for execution.

        Args:
            organization_id: Filter by organization.

        Returns:
            List of due schedules.
        """
        now = datetime.now(timezone.utc)

        query = select(AssessmentSchedule).where(
            and_(
                AssessmentSchedule.status == ScheduleStatus.ACTIVE,
                AssessmentSchedule.next_run_at <= now,
                AssessmentSchedule.has_remaining_runs == True,
            )
        )

        if organization_id:
            query = query.where(AssessmentSchedule.organization_id == organization_id)

        result = await self._session.execute(query)
        return list(result.scalars().all())

    async def create_schedule(
        self,
        assessment_id: uuid.UUID,
        data: dict[str, Any],
        created_by: uuid.UUID,
    ) -> AssessmentSchedule:
        """Create new schedule.

        Args:
            assessment_id: Assessment ID.
            data: Schedule data.
            created_by: User ID.

        Returns:
            Created schedule.
        """
        schedule_type = data.get("schedule_type", ScheduleType.IMMEDIATE)

        schedule = AssessmentSchedule(
            assessment_id=assessment_id,
            schedule_type=schedule_type,
            status=ScheduleStatus.ACTIVE,
            interval_seconds=data.get("interval_seconds"),
            cron_expression=data.get("cron_expression"),
            timezone=data.get("timezone", "UTC"),
            max_runs=data.get("max_runs"),
            config=data.get("config"),
            organization_id=data["organization_id"],
            created_by=created_by,
        )

        # Calculate initial next_run_at
        if schedule_type == ScheduleType.IMMEDIATE:
            schedule.next_run_at = datetime.now(timezone.utc)
        elif schedule_type == ScheduleType.SCHEDULED:
            schedule.next_run_at = data.get("scheduled_at")
        elif schedule_type == ScheduleType.RECURRING:
            schedule.next_run_at = self._calculate_next_recurring(
                data.get("interval_seconds", 3600)
            )

        self._session.add(schedule)
        await self._session.flush()

        logger.info(
            "schedule_created",
            schedule_id=str(schedule.id),
            schedule_type=schedule_type,
            next_run_at=schedule.next_run_at.isoformat() if schedule.next_run_at else None,
        )

        return schedule

    async def update_schedule(
        self,
        schedule_id: uuid.UUID,
        data: dict[str, Any],
    ) -> AssessmentSchedule | None:
        """Update schedule.

        Args:
            schedule_id: Schedule ID.
            data: Update data.

        Returns:
            Updated schedule or None.
        """
        schedule = await self.get_schedule(schedule_id)
        if not schedule:
            return None

        for key, value in data.items():
            if hasattr(schedule, key) and value is not None:
                setattr(schedule, key, value)

        # Recalculate next_run_at if interval changed
        if "interval_seconds" in data and schedule.schedule_type == ScheduleType.RECURRING:
            schedule.next_run_at = self._calculate_next_recurring(
                data["interval_seconds"]
            )

        await self._session.flush()

        logger.info(
            "schedule_updated",
            schedule_id=str(schedule_id),
        )

        return schedule

    async def pause_schedule(self, schedule_id: uuid.UUID) -> AssessmentSchedule:
        """Pause schedule.

        Args:
            schedule_id: Schedule ID.

        Returns:
            Updated schedule.
        """
        schedule = await self.get_schedule(schedule_id)
        if not schedule:
            raise ValueError(f"Schedule not found: {schedule_id}")

        schedule.status = ScheduleStatus.PAUSED
        await self._session.flush()

        logger.info(
            "schedule_paused",
            schedule_id=str(schedule_id),
        )

        return schedule

    async def resume_schedule(self, schedule_id: uuid.UUID) -> AssessmentSchedule:
        """Resume paused schedule.

        Args:
            schedule_id: Schedule ID.

        Returns:
            Updated schedule.
        """
        schedule = await self.get_schedule(schedule_id)
        if not schedule:
            raise ValueError(f"Schedule not found: {schedule_id}")

        schedule.status = ScheduleStatus.ACTIVE
        schedule.next_run_at = self._calculate_next_run(schedule)
        await self._session.flush()

        logger.info(
            "schedule_resumed",
            schedule_id=str(schedule_id),
        )

        return schedule

    async def cancel_schedule(self, schedule_id: uuid.UUID) -> AssessmentSchedule:
        """Cancel schedule.

        Args:
            schedule_id: Schedule ID.

        Returns:
            Updated schedule.
        """
        schedule = await self.get_schedule(schedule_id)
        if not schedule:
            raise ValueError(f"Schedule not found: {schedule_id}")

        schedule.status = ScheduleStatus.CANCELLED
        await self._session.flush()

        logger.info(
            "schedule_cancelled",
            schedule_id=str(schedule_id),
        )

        return schedule

    async def mark_executed(self, schedule_id: uuid.UUID) -> AssessmentSchedule:
        """Mark schedule as executed and update next run time.

        Args:
            schedule_id: Schedule ID.

        Returns:
            Updated schedule.
        """
        schedule = await self.get_schedule(schedule_id)
        if not schedule:
            raise ValueError(f"Schedule not found: {schedule_id}")

        schedule.last_run_at = datetime.now(timezone.utc)
        schedule.run_count += 1

        # Check if max runs reached
        if schedule.max_runs and schedule.run_count >= schedule.max_runs:
            schedule.status = ScheduleStatus.COMPLETED
            schedule.next_run_at = None
        else:
            # Calculate next run
            schedule.next_run_at = self._calculate_next_run(schedule)

        await self._session.flush()

        logger.info(
            "schedule_executed",
            schedule_id=str(schedule_id),
            run_count=schedule.run_count,
            next_run_at=schedule.next_run_at.isoformat() if schedule.next_run_at else None,
        )

        return schedule

    async def delete_schedule(self, schedule_id: uuid.UUID) -> bool:
        """Delete schedule.

        Args:
            schedule_id: Schedule ID.

        Returns:
            True if deleted.
        """
        schedule = await self.get_schedule(schedule_id)
        if not schedule:
            return False

        await self._session.delete(schedule)
        await self._session.flush()

        logger.info(
            "schedule_deleted",
            schedule_id=str(schedule_id),
        )

        return True

    def _calculate_next_recurring(self, interval_seconds: int) -> datetime:
        """Calculate next run time for recurring schedule.

        Args:
            interval_seconds: Interval in seconds.

        Returns:
            Next run time.
        """
        return datetime.now(timezone.utc) + timedelta(seconds=interval_seconds)

    def _calculate_next_run(self, schedule: AssessmentSchedule) -> datetime | None:
        """Calculate next run time based on schedule type.

        Args:
            schedule: Schedule.

        Returns:
            Next run time or None.
        """
        if schedule.schedule_type == ScheduleType.RECURRING and schedule.interval_seconds:
            return self._calculate_next_recurring(schedule.interval_seconds)
        elif schedule.schedule_type == ScheduleType.CRON:
            # In production, would parse cron expression
            # For now, return None (cron would need a cron library)
            return None
        elif schedule.schedule_type == ScheduleType.SCHEDULED:
            # One-time scheduled, no next run
            return None

        return None
