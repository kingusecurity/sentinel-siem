"""Execution Model for Sentinel SIEM.

Scanner execution tracking.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ExecutionState(str, Enum):
    """Execution states."""

    PENDING = "pending"
    QUEUED = "queued"
    INITIALIZING = "initializing"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"
    RETRYING = "retrying"


class ExecutionPriority(str, Enum):
    """Execution priority levels."""

    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    CRITICAL = "critical"


class ScannerExecution(BaseModel):
    """Scanner execution record."""

    execution_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scanner_id: str
    assessment_id: str | None = None
    state: ExecutionState = ExecutionState.PENDING
    priority: ExecutionPriority = ExecutionPriority.NORMAL
    targets: list[dict[str, Any]] = Field(default_factory=list)
    config: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_seconds: float | None = None
    progress: int = 0
    result: dict[str, Any] | None = None
    error: str | None = None
    error_code: str | None = None
    retry_count: int = 0
    max_retries: int = 3
    worker_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    correlation_id: str | None = None
    parent_execution_id: str | None = None

    @property
    def is_terminal(self) -> bool:
        """Check if execution is in terminal state."""
        return self.state in {
            ExecutionState.COMPLETED,
            ExecutionState.FAILED,
            ExecutionState.CANCELLED,
            ExecutionState.TIMEOUT,
        }

    @property
    def is_running(self) -> bool:
        """Check if execution is running."""
        return self.state == ExecutionState.RUNNING

    @property
    def can_retry(self) -> bool:
        """Check if execution can be retried."""
        return (
            self.state in {ExecutionState.FAILED, ExecutionState.TIMEOUT}
            and self.retry_count < self.max_retries
        )

    @property
    def elapsed_seconds(self) -> float | None:
        """Calculate elapsed time."""
        if self.started_at is None:
            return None
        end_time = self.completed_at or datetime.now(timezone.utc)
        return (end_time - self.started_at).total_seconds()

    def start(self) -> None:
        """Start execution."""
        self.state = ExecutionState.RUNNING
        self.started_at = datetime.now(timezone.utc)

    def complete(self, result: dict[str, Any] | None = None) -> None:
        """Complete execution.

        Args:
            result: Execution result.
        """
        self.state = ExecutionState.COMPLETED
        self.completed_at = datetime.now(timezone.utc)
        self.progress = 100
        if result:
            self.result = result
        if self.started_at:
            self.duration_seconds = self.elapsed_seconds

    def fail(self, error: str, error_code: str | None = None) -> None:
        """Fail execution.

        Args:
            error: Error message.
            error_code: Error code.
        """
        self.state = ExecutionState.FAILED
        self.completed_at = datetime.now(timezone.utc)
        self.error = error
        self.error_code = error_code
        if self.started_at:
            self.duration_seconds = self.elapsed_seconds

    def cancel(self) -> None:
        """Cancel execution."""
        self.state = ExecutionState.CANCELLED
        self.completed_at = datetime.now(timezone.utc)
        if self.started_at:
            self.duration_seconds = self.elapsed_seconds

    def timeout(self) -> None:
        """Mark as timed out."""
        self.state = ExecutionState.TIMEOUT
        self.completed_at = datetime.now(timezone.utc)
        self.error = "Execution timed out"
        self.error_code = "TIMEOUT"
        if self.started_at:
            self.duration_seconds = self.elapsed_seconds

    def retry(self) -> None:
        """Retry execution."""
        if not self.can_retry:
            raise ValueError("Cannot retry execution")
        self.retry_count += 1
        self.state = ExecutionState.RETRYING
        self.started_at = None
        self.completed_at = None
        self.duration_seconds = None
        self.progress = 0
        self.error = None
        self.error_code = None

    def update_progress(self, progress: int) -> None:
        """Update progress.

        Args:
            progress: Progress percentage (0-100).
        """
        self.progress = min(100, max(0, progress))

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "execution_id": self.execution_id,
            "scanner_id": self.scanner_id,
            "assessment_id": self.assessment_id,
            "state": self.state.value,
            "priority": self.priority.value,
            "targets": self.targets,
            "config": self.config,
            "created_at": self.created_at.isoformat(),
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "duration_seconds": self.duration_seconds,
            "progress": self.progress,
            "result": self.result,
            "error": self.error,
            "error_code": self.error_code,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "worker_id": self.worker_id,
            "metadata": self.metadata,
            "is_terminal": self.is_terminal,
            "is_running": self.is_running,
            "can_retry": self.can_retry,
            "elapsed_seconds": self.elapsed_seconds,
        }
