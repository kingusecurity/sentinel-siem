"""Progress Model for Sentinel SIEM.

Assessment progress tracking entities.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    Column,
    String,
    DateTime,
    ForeignKey,
    Integer,
    Index,
    JSON,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship

from app.infrastructure.database.base import Base, TimestampMixin


class AssessmentProgress(Base, TimestampMixin):
    """Assessment progress domain model.

    Tracks overall and per-scanner progress.

    Attributes:
        id: Unique progress identifier.
        assessment_id: Associated assessment.
        overall_progress: Overall progress (0-100).
        total_targets: Total number of targets.
        completed_targets: Completed targets.
        failed_targets: Failed targets.
        total_executions: Total executions.
        completed_executions: Completed executions.
        failed_executions: Failed executions.
        scanner_progress: Per-scanner progress.
        target_progress: Per-target progress.
        started_at: Progress tracking start time.
        estimated_completion: Estimated completion time.
        actual_completion: Actual completion time.
        duration_seconds: Elapsed duration in seconds.
    """

    __tablename__ = "assessment_progress"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    assessment_id = Column(UUID(as_uuid=True), ForeignKey("assessments.id"), nullable=False, unique=True, index=True)
    overall_progress = Column(Integer, default=0, nullable=False)
    total_targets = Column(Integer, default=0, nullable=False)
    completed_targets = Column(Integer, default=0, nullable=False)
    failed_targets = Column(Integer, default=0, nullable=False)
    total_executions = Column(Integer, default=0, nullable=False)
    completed_executions = Column(Integer, default=0, nullable=False)
    failed_executions = Column(Integer, default=0, nullable=False)
    scanner_progress = Column(JSON, default=dict, nullable=False)
    target_progress = Column(JSON, default=dict, nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    estimated_completion = Column(DateTime(timezone=True), nullable=True)
    actual_completion = Column(DateTime(timezone=True), nullable=True)
    duration_seconds = Column(Integer, nullable=True)

    # Relationships
    assessment = relationship("Assessment", back_populates="progress")

    @property
    def is_complete(self) -> bool:
        """Check if progress indicates completion."""
        return self.overall_progress >= 100

    @property
    def success_rate(self) -> float:
        """Calculate success rate."""
        if self.total_executions == 0:
            return 0.0
        return (self.completed_executions / self.total_executions) * 100

    def update_overall_progress(self) -> None:
        """Recalculate overall progress from components."""
        if self.total_executions == 0:
            self.overall_progress = 0
            return

        total = self.total_executions
        completed = self.completed_executions
        failed = self.failed_executions

        # Progress is based on completed + failed / total
        self.overall_progress = min(100, int(((completed + failed) / total) * 100))

    def update_scanner_progress(self, scanner_type: str, progress: int) -> None:
        """Update progress for a specific scanner.

        Args:
            scanner_type: Scanner type.
            progress: Progress percentage (0-100).
        """
        if self.scanner_progress is None:
            self.scanner_progress = {}
        self.scanner_progress[scanner_type] = progress

    def update_target_progress(self, target_id: str, progress: int) -> None:
        """Update progress for a specific target.

        Args:
            target_id: Target ID.
            progress: Progress percentage (0-100).
        """
        if self.target_progress is None:
            self.target_progress = {}
        self.target_progress[target_id] = progress

    def calculate_eta(self) -> datetime | None:
        """Calculate estimated time of completion.

        Returns:
            Estimated completion time or None.
        """
        if self.overall_progress <= 0 or self.started_at is None:
            return None

        elapsed = (datetime.now(timezone.utc) - self.started_at).total_seconds()
        if elapsed <= 0:
            return None

        # Estimate based on current progress
        rate = self.overall_progress / elapsed
        remaining = 100 - self.overall_progress
        remaining_seconds = remaining / rate if rate > 0 else 0

        return datetime.now(timezone.utc) + __import__("datetime").timedelta(seconds=remaining_seconds)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "id": str(self.id),
            "assessment_id": str(self.assessment_id),
            "overall_progress": self.overall_progress,
            "total_targets": self.total_targets,
            "completed_targets": self.completed_targets,
            "failed_targets": self.failed_targets,
            "total_executions": self.total_executions,
            "completed_executions": self.completed_executions,
            "failed_executions": self.failed_executions,
            "scanner_progress": self.scanner_progress,
            "target_progress": self.target_progress,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "estimated_completion": self.estimated_completion.isoformat() if self.estimated_completion else None,
            "actual_completion": self.actual_completion.isoformat() if self.actual_completion else None,
            "duration_seconds": self.duration_seconds,
            "is_complete": self.is_complete,
            "success_rate": self.success_rate,
        }
