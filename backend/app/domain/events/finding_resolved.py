"""FindingResolved event for Sentinel SIEM.

Event emitted when a finding is resolved.
No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.domain.common.domain_event import DomainEvent
from app.domain.entities.finding import FindingId
from app.domain.value_objects.finding_status import FindingStatus


@dataclass(frozen=True)
class FindingResolved(DomainEvent):
    """Event emitted when a finding is resolved.

    Attributes:
        finding_id: The resolved finding's ID.
        resolved_at: When the finding was resolved.
        resolution: How the finding was resolved.
    """

    finding_id: FindingId = field(default_factory=FindingId.generate)
    resolved_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolution: FindingStatus = field(default_factory=FindingStatus.resolved)
