"""Finding entity for Sentinel SIEM.

Represents a security finding discovered during assessment.
No infrastructure dependencies.

Example:
    finding = Finding.create(
        title="SQL Injection vulnerability",
        severity=Severity.HIGH,
        asset=asset
    )
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.domain.common.entity import Entity
from app.domain.common.identifier import Identifier
from app.domain.common.exceptions import BusinessRuleError, ValidationError
from app.domain.common.constants import MAX_NAME_LENGTH, MAX_DESCRIPTION_LENGTH
from app.domain.value_objects.severity import Severity
from app.domain.value_objects.risk_score import RiskScore
from app.domain.value_objects.finding_status import FindingStatus


class FindingId(Identifier):
    """Strongly typed identifier for findings."""
    pass


@dataclass
class Finding(Entity):
    """Finding entity.

    Represents a security finding discovered during an assessment.

    Business Rules:
    - A finding must have a title and description
    - Severity must be specified
    - Status transitions must follow the allowed path
    - Critical findings must be resolved before assessment completion
    """

    id: FindingId = field(default_factory=FindingId.generate)
    title: str = ""
    description: str = ""
    severity: Severity = field(default_factory=Severity.medium)
    risk_score: RiskScore = field(default_factory=RiskScore.zero)
    status: FindingStatus = field(default_factory=FindingStatus.open)
    asset_id: Identifier | None = None
    assessment_id: Identifier | None = None
    recommendation: str = ""
    references: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    discovered_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    resolved_at: datetime | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        """Validate the finding."""
        if not self.title:
            raise ValidationError("Finding.title", "Title cannot be empty")

        if len(self.title) > MAX_NAME_LENGTH:
            raise ValidationError(
                "Finding.title",
                f"Title exceeds maximum length of {MAX_NAME_LENGTH}"
            )

        if len(self.description) > MAX_DESCRIPTION_LENGTH:
            raise ValidationError(
                "Finding.description",
                f"Description exceeds maximum length of {MAX_DESCRIPTION_LENGTH}"
            )

    @classmethod
    def create(
        cls,
        title: str,
        description: str = "",
        severity: Severity | None = None,
        asset_id: Identifier | None = None,
        assessment_id: Identifier | None = None,
    ) -> Finding:
        """Create a new finding.

        Args:
            title: The finding title.
            description: The finding description.
            severity: The severity level.
            asset_id: The affected asset.
            assessment_id: The assessment this finding belongs to.

        Returns:
            A new Finding instance.
        """
        return cls(
            title=title,
            description=description,
            severity=severity or Severity.medium(),
            asset_id=asset_id,
            assessment_id=assessment_id,
        )

    def acknowledge(self) -> None:
        """Acknowledge the finding.

        Business Rules:
        - Finding must be in OPEN status
        """
        if not self.status.is_open:
            raise BusinessRuleError(
                "finding_acknowledge",
                f"Cannot acknowledge finding in {self.status} status"
            )

        self.status = FindingStatus.in_progress()
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def resolve(self) -> None:
        """Resolve the finding.

        Business Rules:
        - Finding must be in IN_PROGRESS status
        """
        if not self.status.is_in_progress:
            raise BusinessRuleError(
                "finding_resolve",
                f"Cannot resolve finding in {self.status} status"
            )

        self.status = FindingStatus.resolved()
        self.resolved_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def mark_false_positive(self) -> None:
        """Mark the finding as a false positive.

        Business Rules:
        - Finding must not be in terminal state
        """
        if self.status.is_terminal:
            raise BusinessRuleError(
                "finding_false_positive",
                f"Cannot mark finding as false positive in {self.status} status"
            )

        self.status = FindingStatus.false_positive()
        self.resolved_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    def accept(self) -> None:
        """Accept the risk and close the finding.

        Business Rules:
        - Finding must not be in terminal state
        """
        if self.status.is_terminal:
            raise BusinessRuleError(
                "finding_accept",
                f"Cannot accept finding in {self.status} status"
            )

        self.status = FindingStatus.accepted()
        self.resolved_at = datetime.now(timezone.utc)
        self.updated_at = datetime.now(timezone.utc)
        self.increment_version()

    @property
    def is_open(self) -> bool:
        return self.status.is_open

    @property
    def is_resolved(self) -> bool:
        return self.status.is_resolved

    @property
    def is_critical(self) -> bool:
        return self.severity.is_critical

    @property
    def requires_immediate_action(self) -> bool:
        return self.severity.requires_immediate_action and self.status.is_actionable
