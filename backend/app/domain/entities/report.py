"""Report aggregate root for Sentinel SIEM.

Core aggregate for security reports. Manages report generation
and distribution lifecycle.

No infrastructure dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.domain.common.aggregate import AggregateRoot
from app.domain.common.identifier import Identifier
from app.domain.common.domain_event import DomainEvent
from app.domain.common.exceptions import BusinessRuleError, ValidationError
from app.domain.common.constants import MAX_NAME_LENGTH
from app.domain.value_objects.report_type import ReportType


class ReportId(Identifier):
    """Strongly typed identifier for reports."""
    pass


@dataclass
class Report(AggregateRoot):
    """Report aggregate root.

    Manages the lifecycle of security reports.

    Business Rules:
    - A report must have a title and type
    - Compliance reports require approval before distribution
    - Reports can only be generated once
    - Executive reports require approval
    """

    id: ReportId = field(default_factory=ReportId.generate)
    title: str = ""
    report_type: ReportType = field(default_factory=ReportType.summary)
    assessment_id: Identifier | None = None
    content: dict[str, Any] = field(default_factory=dict)
    status: str = "DRAFT"
    is_approved: bool = False
    approved_by: Identifier | None = None
    approved_at: datetime | None = None
    generated_at: datetime | None = None
    distributed_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the report."""
        if not self.title:
            raise ValidationError("Report.title", "Title cannot be empty")

        if len(self.title) > MAX_NAME_LENGTH:
            raise ValidationError(
                "Report.title",
                f"Title exceeds maximum length of {MAX_NAME_LENGTH}"
            )

    @classmethod
    def create(
        cls,
        title: str,
        report_type: ReportType | None = None,
        assessment_id: Identifier | None = None,
    ) -> Report:
        """Create a new report.

        Args:
            title: The report title.
            report_type: The report type.
            assessment_id: The assessment this report is based on.

        Returns:
            A new Report instance.
        """
        report = cls(
            title=title,
            report_type=report_type or ReportType.summary(),
            assessment_id=assessment_id,
        )
        report.add_event(ReportCreated(
            report_id=report.id,
            title=report.title,
        ))
        return report

    def generate(self, content: dict[str, Any]) -> None:
        """Generate the report with content.

        Business Rules:
        - Report must be in DRAFT status
        - Content cannot be empty
        """
        if self.status != "DRAFT":
            raise BusinessRuleError(
                "report_generate",
                f"Cannot generate report in {self.status} status"
            )

        if not content:
            raise BusinessRuleError(
                "report_generate",
                "Report content cannot be empty"
            )

        self.content = content
        self.status = "GENERATED"
        self.generated_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

        self.add_event(ReportGenerated(
            report_id=self.id,
            generated_at=self.generated_at,
        ))

    def approve(self, approver_id: Identifier) -> None:
        """Approve the report.

        Business Rules:
        - Report must be in GENERATED status
        - Compliance and executive reports require approval
        """
        if self.status != "GENERATED":
            raise BusinessRuleError(
                "report_approve",
                f"Cannot approve report in {self.status} status"
            )

        self.is_approved = True
        self.approved_by = approver_id
        self.approved_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def distribute(self) -> None:
        """Distribute the report.

        Business Rules:
        - Report must be approved (if required)
        - Report must be in GENERATED status
        """
        if self.status != "GENERATED":
            raise BusinessRuleError(
                "report_distribute",
                f"Cannot distribute report in {self.status} status"
            )

        if self.report_type.requires_approval and not self.is_approved:
            raise BusinessRuleError(
                "report_distribute",
                "Report requires approval before distribution"
            )

        self.status = "DISTRIBUTED"
        self.distributed_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    @property
    def is_draft(self) -> bool:
        return self.status == "DRAFT"

    @property
    def is_generated(self) -> bool:
        return self.status == "GENERATED"

    @property
    def is_distributed(self) -> bool:
        return self.status == "DISTRIBUTED"

    @property
    def requires_approval(self) -> bool:
        return self.report_type.requires_approval


@dataclass(frozen=True)
class ReportCreated(DomainEvent):
    """Event emitted when a report is created."""
    report_id: ReportId = field(default_factory=ReportId.generate)
    title: str = ""


@dataclass(frozen=True)
class ReportGenerated(DomainEvent):
    """Event emitted when a report is generated."""
    report_id: ReportId = field(default_factory=ReportId.generate)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
