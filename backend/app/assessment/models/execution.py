"""Execution Model for Sentinel SIEM.

Assessment execution entities for tracking scanner runs.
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


class ExecutionState(str, Enum):
    """Execution states."""

    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"
    RETRYING = "retrying"


class ExecutionPhase(str, Enum):
    """Execution phases."""

    INITIALIZATION = "initialization"
    DISCOVERY = "discovery"
    SCANNING = "scanning"
    ANALYSIS = "analysis"
    REPORTING = "reporting"
    CLEANUP = "cleanup"


class AssessmentExecution(Base, TimestampMixin):
    """Assessment execution domain model.

    Tracks individual scanner execution within an assessment.

    Attributes:
        id: Unique execution identifier.
        assessment_id: Parent assessment.
        target_id: Target being scanned.
        scanner_type: Type of scanner.
        state: Current execution state.
        phase: Current execution phase.
        started_at: Execution start time.
        completed_at: Execution completion time.
        duration: Execution duration in seconds.
        progress: Progress percentage (0-100).
        result: Execution result data.
        error_message: Error message if failed.
        retry_count: Current retry count.
        max_retries: Maximum allowed retries.
        config: Scanner-specific configuration.
        worker_id: Assigned worker (for distributed execution).
        metadata: Additional metadata.
    """

    __tablename__ = "assessment_executions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id = Column(UUID(as_uuid=True), ForeignKey("assessments.id"), nullable=False, index=True)
    target_id = Column(UUID(as_uuid=True), ForeignKey("assessment_targets.id"), nullable=False, index=True)
    scanner_type = Column(String(50), nullable=False, index=True)
    state = Column(String(20), nullable=False, default=ExecutionState.PENDING, index=True)
    phase = Column(String(20), nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    duration = Column(Integer, nullable=True)
    progress = Column(Integer, default=0, nullable=False)
    result = Column(JSON, nullable=True)
    error_message = Column(Text, nullable=True)
    retry_count = Column(Integer, default=0, nullable=False)
    max_retries = Column(Integer, default=3, nullable=False)
    config = Column(JSON, nullable=True)
    worker_id = Column(String(100), nullable=True, index=True)
    metadata = Column(JSON, nullable=True)

    # Relationships
    assessment = relationship("Assessment", back_populates="executions")
    target = relationship("AssessmentTarget")

    __table_args__ = (
        Index("ix_executions_assessment_state", "assessment_id", "state"),
        Index("ix_executions_assessment_scanner", "assessment_id", "scanner_type"),
        Index("ix_executions_target_state", "target_id", "state"),
        Index("ix_executions_worker_state", "worker_id", "state"),
    )

    @property
    def is_terminal(self) -> bool:
        """Check if execution is in a terminal state."""
        return self.state in {
            ExecutionState.COMPLETED,
            ExecutionState.FAILED,
            ExecutionState.CANCELLED,
            ExecutionState.TIMEOUT,
        }

    @property
    def is_running(self) -> bool:
        """Check if execution is currently running."""
        return self.state == ExecutionState.RUNNING

    @property
    def can_retry(self) -> bool:
        """Check if execution can be retried."""
        return (
            self.state in {ExecutionState.FAILED, ExecutionState.TIMEOUT}
            and self.retry_count < self.max_retries
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "id": str(self.id),
            "assessment_id": str(self.assessment_id),
            "target_id": str(self.target_id),
            "scanner_type": self.scanner_type,
            "state": self.state,
            "phase": self.phase,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration": self.duration,
            "progress": self.progress,
            "result": self.result,
            "error_message": self.error_message,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "config": self.config,
            "worker_id": self.worker_id,
            "metadata": self.metadata,
            "is_terminal": self.is_terminal,
            "is_running": self.is_running,
            "can_retry": self.can_retry,
        }
