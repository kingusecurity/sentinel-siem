"""AssessmentCreated event for Sentinel SIEM.

Event emitted when a new assessment is created.
No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.domain.common.domain_event import DomainEvent
from app.domain.entities.assessment import AssessmentId


@dataclass(frozen=True)
class AssessmentCreated(DomainEvent):
    """Event emitted when an assessment is created.

    Attributes:
        assessment_id: The created assessment's ID.
        name: The assessment name.
        created_by: Optional user ID who created it.
    """

    assessment_id: AssessmentId = field(default_factory=AssessmentId.generate)
    name: str = ""
    created_by: str | None = None
