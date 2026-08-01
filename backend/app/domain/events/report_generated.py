"""ReportGenerated event for Sentinel SIEM.

Event emitted when a report is generated.
No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.domain.common.domain_event import DomainEvent
from app.domain.entities.report import ReportId
from app.domain.value_objects.report_type import ReportType


@dataclass(frozen=True)
class ReportGenerated(DomainEvent):
    """Event emitted when a report is generated.

    Attributes:
        report_id: The generated report's ID.
        report_type: The type of report.
        generated_at: When the report was generated.
        title: The report title.
    """

    report_id: ReportId = field(default_factory=ReportId.generate)
    report_type: ReportType = field(default_factory=ReportType.summary)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    title: str = ""
