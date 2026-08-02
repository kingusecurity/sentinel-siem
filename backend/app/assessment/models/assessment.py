"""Assessment Model for Sentinel SIEM.

Core assessment entity with state machine.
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


class AssessmentState(str, Enum):
    """Assessment lifecycle states."""

    DRAFT = "draft"
    QUEUED = "queued"
    PLANNING = "planning"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"
    ARCHIVED = "archived"


class AssessmentPriority(str, Enum):
    """Assessment priority levels."""

    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    CRITICAL = "critical"


class AssessmentType(str, Enum):
    """Assessment types."""

    QUICK_SCAN = "quick_scan"
    FULL_ASSESSMENT = "full_assessment"
    EXTERNAL_ATTACK_SURFACE = "external_attack_surface"
    INTERNAL_NETWORK = "internal_network"
    WEB_APPLICATION = "web_application"
    COMPLIANCE = "compliance"
    CUSTOM = "custom"


# Valid state transitions
VALID_TRANSITIONS: dict[AssessmentState, set[AssessmentState]] = {
    AssessmentState.DRAFT: {
        AssessmentState.QUEUED,
        AssessmentState.CANCELLED,
    },
    AssessmentState.QUEUED: {
        AssessmentState.PLANNING,
        AssessmentState.CANCELLED,
    },
    AssessmentState.PLANNING: {
        AssessmentState.RUNNING,
        AssessmentState.QUEUED,
        AssessmentState.CANCELLED,
        AssessmentState.FAILED,
    },
    AssessmentState.RUNNING: {
        AssessmentState.PAUSED,
        AssessmentState.COMPLETED,
        AssessmentState.CANCELLED,
        AssessmentState.FAILED,
    },
    AssessmentState.PAUSED: {
        AssessmentState.RUNNING,
        AssessmentState.CANCELLED,
    },
    AssessmentState.COMPLETED: {
        AssessmentState.ARCHIVED,
    },
    AssessmentState.CANCELLED: set(),
    AssessmentState.FAILED: {
        AssessmentState.QUEUED,
    },
    AssessmentState.ARCHIVED: set(),
}


class Assessment(Base, TimestampMixin):
    """Assessment domain model.

    Core entity representing a cybersecurity assessment.

    Attributes:
        id: Unique assessment identifier.
        name: Assessment name.
        description: Assessment description.
        assessment_type: Type of assessment.
        state: Current lifecycle state.
        priority: Assessment priority.
        organization_id: Owning organization.
        profile_id: Assessment profile.
        created_by: User who created assessment.
        scheduled_at: Optional scheduled start time.
        started_at: Actual start time.
        completed_at: Completion time.
        cancelled_at: Cancellation time.
        failure_reason: Reason for failure.
        metadata: Additional metadata.
        tags: Optional tags for grouping.
        config: Assessment configuration.
        error_count: Number of errors encountered.
        retry_count: Number of retries.
        max_retries: Maximum allowed retries.
    """

    __tablename__ = "assessments"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False, index=True)
    description = Column(Text, nullable=True)
    assessment_type = Column(String(50), nullable=False, index=True)
    state = Column(String(20), nullable=False, default=AssessmentState.DRAFT, index=True)
    priority = Column(String(20), nullable=False, default=AssessmentPriority.NORMAL)
    organization_id = Column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False, index=True)
    profile_id = Column(UUID(as_uuid=True), ForeignKey("assessment_profiles.id"), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)
    scheduled_at = Column(DateTime(timezone=True), nullable=True, index=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)
    failure_reason = Column(Text, nullable=True)
    metadata = Column(JSON, nullable=True)
    tags = Column(JSON, nullable=True)
    config = Column(JSON, nullable=True)
    error_count = Column(Integer, default=0, nullable=False)
    retry_count = Column(Integer, default=0, nullable=False)
    max_retries = Column(Integer, default=3, nullable=False)

    # Relationships
    targets = relationship("AssessmentTarget", back_populates="assessment", lazy="selectin")
    executions = relationship("AssessmentExecution", back_populates="assessment", lazy="selectin")
    progress = relationship("AssessmentProgress", back_populates="assessment", uselist=False, lazy="selectin")
    summary = relationship("AssessmentSummary", back_populates="assessment", uselist=False, lazy="selectin")
    profile = relationship("AssessmentProfile", back_populates="assessments", lazy="selectin")

    __table_args__ = (
        Index("ix_assessments_org_state", "organization_id", "state"),
        Index("ix_assessments_org_type", "organization_id", "assessment_type"),
        Index("ix_assessments_priority_state", "priority", "state"),
    )

    @property
    def is_terminal(self) -> bool:
        """Check if assessment is in a terminal state."""
        return self.state in {
            AssessmentState.COMPLETED,
            AssessmentState.CANCELLED,
            AssessmentState.ARCHIVED,
        }

    @property
    def duration(self) -> float | None:
        """Calculate assessment duration in seconds."""
        if self.started_at is None:
            return None
        end_time = self.completed_at or datetime.now(timezone.utc)
        return (end_time - self.started_at).total_seconds()

    def can_transition(self, new_state: AssessmentState) -> bool:
        """Check if state transition is valid.

        Args:
            new_state: Target state.

        Returns:
            True if transition is valid.
        """
        current_state = AssessmentState(self.state)
        return new_state in VALID_TRANSITIONS.get(current_state, set())

    def get_valid_transitions(self) -> set[AssessmentState]:
        """Get valid transitions from current state.

        Returns:
            Set of valid target states.
        """
        current_state = AssessmentState(self.state)
        return VALID_TRANSITIONS.get(current_state, set())

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "id": str(self.id),
            "name": self.name,
            "description": self.description,
            "assessment_type": self.assessment_type,
            "state": self.state,
            "priority": self.priority,
            "organization_id": str(self.organization_id),
            "profile_id": str(self.profile_id) if self.profile_id else None,
            "created_by": str(self.created_by),
            "scheduled_at": self.scheduled_at.isoformat() if self.scheduled_at else None,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "cancelled_at": self.cancelled_at.isoformat() if self.cancelled_at else None,
            "failure_reason": self.failure_reason,
            "metadata": self.metadata,
            "tags": self.tags,
            "config": self.config,
            "error_count": self.error_count,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "duration": self.duration,
            "is_terminal": self.is_terminal,
            "valid_transitions": [s.value for s in self.get_valid_transitions()],
        }
