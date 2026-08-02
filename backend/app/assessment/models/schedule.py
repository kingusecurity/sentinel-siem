"""Schedule Model for Sentinel SIEM.

Assessment scheduling entities.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from sqlalchemy import (
    Column,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Integer,
    Index,
    JSON,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class ScheduleType(str, Enum):
    """Schedule types."""

    IMMEDIATE = "immediate"
    SCHEDULED = "scheduled"
    RECURRING = "recurring"
    CRON = "cron"
    MANUAL = "manual"


class ScheduleStatus(str, Enum):
    """Schedule status."""

    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


class AssessmentSchedule(Base, TimestampMixin):
    """Assessment schedule domain model.

    Manages scheduling for assessments.

    Attributes:
        id: Unique schedule identifier.
        assessment_id: Associated assessment.
        schedule_type: Type of schedule.
        status: Schedule status.
        next_run_at: Next scheduled run time.
        last_run_at: Last execution time.
        interval_seconds: Interval for recurring schedules.
        cron_expression: Cron expression for cron schedules.
        timezone: Timezone for schedule.
        max_runs: Maximum number of runs (null for unlimited).
        run_count: Current run count.
        config: Schedule-specific configuration.
        organization_id: Owning organization.
        created_by: User who created schedule.
    """

    __tablename__ = "assessment_schedules"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id = Column(UUID(as_uuid=True), ForeignKey("assessments.id"), nullable=False, index=True)
    schedule_type = Column(String(20), nullable=False, index=True)
    status = Column(String(20), nullable=False, default=ScheduleStatus.ACTIVE, index=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True, index=True)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    interval_seconds = Column(Integer, nullable=True)
    cron_expression = Column(String(100), nullable=True)
    timezone = Column(String(50), default="UTC", nullable=False)
    max_runs = Column(Integer, nullable=True)
    run_count = Column(Integer, default=0, nullable=False)
    config = Column(JSON, nullable=True)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)

    # Relationships
    assessment = relationship("Assessment")

    __table_args__ = (
        Index("ix_schedules_org_status", "organization_id", "status"),
        Index("ix_schedules_next_run", "next_run_at", "status"),
        Index("ix_schedules_assessment", "assessment_id"),
    )

    @property
    def is_active(self) -> bool:
        """Check if schedule is active."""
        return self.status == ScheduleStatus.ACTIVE

    @property
    def has_remaining_runs(self) -> bool:
        """Check if schedule has remaining runs."""
        if self.max_runs is None:
            return True
        return self.run_count < self.max_runs

    @property
    def is_due(self) -> bool:
        """Check if schedule is due for execution."""
        if not self.is_active or not self.has_remaining_runs:
            return False
        if self.next_run_at is None:
            return False
        return datetime.now(timezone.utc) >= self.next_run_at

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "id": str(self.id),
            "assessment_id": str(self.assessment_id),
            "schedule_type": self.schedule_type,
            "status": self.status,
            "next_run_at": self.next_run_at.isoformat() if self.next_run_at else None,
            "last_run_at": self.last_run_at.isoformat() if self.last_run_at else None,
            "interval_seconds": self.interval_seconds,
            "cron_expression": self.cron_expression,
            "timezone": self.timezone,
            "max_runs": self.max_runs,
            "run_count": self.run_count,
            "config": self.config,
            "organization_id": str(self.organization_id),
            "created_by": str(self.created_by),
            "is_active": self.is_active,
            "has_remaining_runs": self.has_remaining_runs,
            "is_due": self.is_due,
        }
