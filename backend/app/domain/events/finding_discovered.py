"""FindingDiscovered event for Sentinel SIEM.

Event emitted when a new finding is discovered.
No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.domain.common.domain_event import DomainEvent
from app.domain.entities.finding import FindingId
from app.domain.entities.assessment import AssessmentId
from app.domain.entities.asset import AssetId
from app.domain.value_objects.severity import Severity


@dataclass(frozen=True)
class FindingDiscovered(DomainEvent):
    """Event emitted when a finding is discovered.

    Attributes:
        finding_id: The discovered finding's ID.
        assessment_id: The assessment where it was found.
        asset_id: The affected asset.
        severity: The finding severity.
        title: The finding title.
    """

    finding_id: FindingId = field(default_factory=FindingId.generate)
    assessment_id: AssessmentId | None = None
    asset_id: AssetId | None = None
    severity: Severity = field(default_factory=Severity.medium)
    title: str = ""
