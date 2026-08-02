"""Assessment Events for Sentinel SIEM.

Assessment event definitions.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AssessmentEvent:
    """Base assessment event."""

    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    event_type: str = ""
    assessment_id: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    organization_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AssessmentCreatedEvent(AssessmentEvent):
    """Assessment created event."""

    event_type: str = "assessment.created"
    name: str = ""
    assessment_type: str = ""
    created_by: str = ""


@dataclass
class AssessmentQueuedEvent(AssessmentEvent):
    """Assessment queued event."""

    event_type: str = "assessment.queued"
    queued_at: str = ""


@dataclass
class AssessmentStartedEvent(AssessmentEvent):
    """Assessment started event."""

    event_type: str = "assessment.started"
    started_at: str = ""
    target_count: int = 0
    scanner_count: int = 0


@dataclass
class AssessmentPausedEvent(AssessmentEvent):
    """Assessment paused event."""

    event_type: str = "assessment.paused"
    paused_at: str = ""
    reason: str = ""


@dataclass
class AssessmentResumedEvent(AssessmentEvent):
    """Assessment resumed event."""

    event_type: str = "assessment.resumed"
    resumed_at: str = ""


@dataclass
class AssessmentCompletedEvent(AssessmentEvent):
    """Assessment completed event."""

    event_type: str = "assessment.completed"
    completed_at: str = ""
    duration_seconds: int = 0
    total_findings: int = 0
    risk_score: float = 0.0


@dataclass
class AssessmentCancelledEvent(AssessmentEvent):
    """Assessment cancelled event."""

    event_type: str = "assessment.cancelled"
    cancelled_at: str = ""
    reason: str = ""


@dataclass
class AssessmentFailedEvent(AssessmentEvent):
    """Assessment failed event."""

    event_type: str = "assessment.failed"
    failed_at: str = ""
    error_message: str = ""
    error_code: str = ""


@dataclass
class AssessmentArchivedEvent(AssessmentEvent):
    """Assessment archived event."""

    event_type: str = "assessment.archived"
    archived_at: str = ""


@dataclass
class ExecutionCreatedEvent(AssessmentEvent):
    """Execution created event."""

    event_type: str = "execution.created"
    execution_id: str = ""
    target_id: str = ""
    scanner_type: str = ""


@dataclass
class ExecutionStartedEvent(AssessmentEvent):
    """Execution started event."""

    event_type: str = "execution.started"
    execution_id: str = ""
    target_id: str = ""
    scanner_type: str = ""
    worker_id: str = ""


@dataclass
class ExecutionCompletedEvent(AssessmentEvent):
    """Execution completed event."""

    event_type: str = "execution.completed"
    execution_id: str = ""
    target_id: str = ""
    scanner_type: str = ""
    duration_seconds: int = 0


@dataclass
class ExecutionFailedEvent(AssessmentEvent):
    """Execution failed event."""

    event_type: str = "execution.failed"
    execution_id: str = ""
    target_id: str = ""
    scanner_type: str = ""
    error_message: str = ""


@dataclass
class TargetAddedEvent(AssessmentEvent):
    """Target added event."""

    event_type: str = "target.added"
    target_id: str = ""
    target_type: str = ""
    address: str = ""


@dataclass
class TargetValidatedEvent(AssessmentEvent):
    """Target validated event."""

    event_type: str = "target.validated"
    target_id: str = ""
    is_valid: bool = True
    validation_result: dict[str, Any] = field(default_factory=dict)
