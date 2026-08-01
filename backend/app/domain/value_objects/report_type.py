"""ReportType value object for Sentinel SIEM.

Immutable value object for report types with classification.
No infrastructure dependencies.

Example:
    report_type = ReportType.COMPLIANCE
    if report_type.is_scheduled:
        print("Scheduled report")
"""

from __future__ import annotations

from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError


@dataclass(frozen=True)
class ReportType(ValueObject):
    """Immutable value object for report types.

    Attributes:
        value: The report type string.
        is_scheduled: Whether this report type is typically scheduled.
    """

    value: str
    is_scheduled: bool

    def __post_init__(self) -> None:
        """Validate the report type."""
        if not self.value:
            raise ValidationError("ReportType", "Report type cannot be empty")

        if len(self.value) > 50:
            raise ValidationError("ReportType", "Report type too long")

        # Normalize to uppercase
        object.__setattr__(self, "value", self.value.upper().strip())

        # Auto-classify scheduling
        scheduled_types = {"COMPLIANCE", "EXECUTIVE", "WEEKLY", "MONTHLY"}
        object.__setattr__(
            self, "is_scheduled", self.value in scheduled_types
        )

    @property
    def is_compliance(self) -> bool:
        return self.value == "COMPLIANCE"

    @property
    def is_executive(self) -> bool:
        return self.value == "EXECUTIVE"

    @property
    def is_technical(self) -> bool:
        return self.value == "TECHNICAL"

    @property
    def is_incident(self) -> bool:
        return self.value == "INCIDENT"

    @property
    def is_summary(self) -> bool:
        return self.value == "SUMMARY"

    @property
    def requires_approval(self) -> bool:
        """Check if this report type requires approval before distribution."""
        return self.value in {"COMPLIANCE", "EXECUTIVE"}

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"ReportType('{self.value}')"

    # Pre-defined report types
    @classmethod
    def compliance(cls) -> ReportType:
        return cls("COMPLIANCE", is_scheduled=True)

    @classmethod
    def executive(cls) -> ReportType:
        return cls("EXECUTIVE", is_scheduled=True)

    @classmethod
    def technical(cls) -> ReportType:
        return cls("TECHNICAL", is_scheduled=False)

    @classmethod
    def incident(cls) -> ReportType:
        return cls("INCIDENT", is_scheduled=False)

    @classmethod
    def summary(cls) -> ReportType:
        return cls("SUMMARY", is_scheduled=True)
