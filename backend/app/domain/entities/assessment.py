"""Assessment aggregate root for Sentinel SIEM.

Core aggregate for security assessments. Manages findings,
assets, and assessment lifecycle.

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
from app.domain.common.constants import MAX_NAME_LENGTH, MAX_DESCRIPTION_LENGTH


class AssessmentId(Identifier):
    """Strongly typed identifier for assessments."""
    pass


@dataclass
class Assessment(AggregateRoot):
    """Assessment aggregate root.

    Manages the lifecycle of a security assessment including
    findings, assets, and completion status.

    Business Rules:
    - An assessment must have a name
    - An assessment cannot be completed with critical findings unresolved
    - An assessment can only be completed once
    - Findings must be associated with the assessment
    """

    id: AssessmentId = field(default_factory=AssessmentId.generate)
    name: str = ""
    description: str = ""
    status: str = "DRAFT"
    assets: list[Any] = field(default_factory=list)
    findings: list[Any] = field(default_factory=list)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the assessment."""
        if not self.name:
            raise ValidationError("Assessment.name", "Name cannot be empty")

        if len(self.name) > MAX_NAME_LENGTH:
            raise ValidationError(
                "Assessment.name",
                f"Name exceeds maximum length of {MAX_NAME_LENGTH}"
            )

        if len(self.description) > MAX_DESCRIPTION_LENGTH:
            raise ValidationError(
                "Assessment.description",
                f"Description exceeds maximum length of {MAX_DESCRIPTION_LENGTH}"
            )

    @classmethod
    def create(cls, name: str, description: str = "") -> Assessment:
        """Create a new assessment.

        Args:
            name: The assessment name.
            description: Optional description.

        Returns:
            A new Assessment instance.
        """
        assessment = cls(
            name=name,
            description=description,
            status="DRAFT",
        )
        assessment.add_event(AssessmentCreated(
            assessment_id=assessment.id,
            name=assessment.name,
        ))
        return assessment

    def start(self) -> None:
        """Start the assessment.

        Business Rules:
        - Assessment must be in DRAFT status
        - Must have at least one asset
        """
        if self.status != "DRAFT":
            raise BusinessRuleError(
                "assessment_start",
                f"Cannot start assessment in {self.status} status"
            )

        if not self.assets:
            raise BusinessRuleError(
                "assessment_start",
                "Assessment must have at least one asset"
            )

        self.status = "IN_PROGRESS"
        self.started_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def complete(self) -> None:
        """Complete the assessment.

        Business Rules:
        - Assessment must be IN_PROGRESS
        - Cannot have unresolved critical findings
        """
        if self.status != "IN_PROGRESS":
            raise BusinessRuleError(
                "assessment_complete",
                f"Cannot complete assessment in {self.status} status"
            )

        # Check for unresolved critical findings
        critical_findings = [
            f for f in self.findings
            if hasattr(f, 'severity') and f.severity.is_critical
            and hasattr(f, 'status') and not f.status.is_terminal
        ]

        if critical_findings:
            raise BusinessRuleError(
                "assessment_complete",
                "Cannot complete assessment with unresolved critical findings"
            )

        self.status = "COMPLETED"
        self.completed_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

        self.add_event(AssessmentCompleted(
            assessment_id=self.id,
            completed_at=self.completed_at,
        ))

    def add_asset(self, asset: Any) -> None:
        """Add an asset to the assessment.

        Args:
            asset: The asset to add.
        """
        if self.status not in ("DRAFT", "IN_PROGRESS"):
            raise BusinessRuleError(
                "assessment_add_asset",
                f"Cannot add assets to assessment in {self.status} status"
            )

        if asset not in self.assets:
            self.assets.append(asset)
            self.updated_at = datetime.now(timezone.utc)
            self.increment_version()

    def add_finding(self, finding: Any) -> None:
        """Add a finding to the assessment.

        Args:
            finding: The finding to add.
        """
        if self.status != "IN_PROGRESS":
            raise BusinessRuleError(
                "assessment_add_finding",
                f"Cannot add findings to assessment in {self.status} status"
            )

        if finding not in self.findings:
            self.findings.append(finding)
            self.updated_at = datetime.now(timezone.utc)
            self.increment_version()

    @property
    def is_draft(self) -> bool:
        return self.status == "DRAFT"

    @property
    def is_in_progress(self) -> bool:
        return self.status == "IN_PROGRESS"

    @property
    def is_completed(self) -> bool:
        return self.status == "COMPLETED"

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def asset_count(self) -> int:
        return len(self.assets)

    @property
    def critical_findings_count(self) -> int:
        return len([
            f for f in self.findings
            if hasattr(f, 'severity') and f.severity.is_critical
        ])


@dataclass(frozen=True)
class AssessmentCreated(DomainEvent):
    """Event emitted when an assessment is created."""
    assessment_id: AssessmentId = field(default_factory=AssessmentId.generate)
    name: str = ""


@dataclass(frozen=True)
class AssessmentCompleted(DomainEvent):
    """Event emitted when an assessment is completed."""
    assessment_id: AssessmentId = field(default_factory=AssessmentId.generate)
    completed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
