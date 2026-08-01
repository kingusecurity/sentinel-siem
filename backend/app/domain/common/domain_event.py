"""Domain Event base class for Sentinel SIEM.

Immutable events that represent something that happened in the domain.
Events are used for side effects and inter-aggregate communication.

Example:
    event = AssessmentCreated(
        assessment_id=assessment.id,
        name=assessment.name,
        timestamp=datetime.now(timezone.utc)
    )
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class DomainEvent:
    """Base class for domain events.

    Domain events are:
    - Immutable (frozen dataclass)
    - Timestamped
    - Carry only domain-relevant data
    - Used for side effects and integration

    Example:
        @dataclass(frozen=True)
        class FindingDiscovered(DomainEvent):
            finding_id: FindingId
            severity: Severity
    """

    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = field(default_factory=dict)

    def __str__(self) -> str:
        """Human-readable event representation."""
        return f"{self.__class__.__name__}(event_id='{self.event_id}')"

    def __repr__(self) -> str:
        """Developer-friendly event representation."""
        return self.__str__()
