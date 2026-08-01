"""AssessmentCompleted event for Sentinel SIEM.

Event emitted when an assessment is completed.
No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.domain.common.domain_event import DomainEvent
from app.domain.entities.assessment import AssessmentId


@dataclass(frozen=True)
class AssessmentCompleted(DomainEvent):
    """Event emitted when an assessment is completed.

    Attributes:
        assessment_id: The completed assessment's ID.
        completed_at: When the assessment was completed.
        finding_count: Total number of findings.
        critical_count: Number of critical findings.
    """

    assessment_id: AssessmentId = field(default_factory=AssessmentId.generate)
    completed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finding_count: int = 0
    critical_count: int = 0
