"""Severity value object for Sentinel SIEM.

Immutable value object for severity levels with business logic.
No infrastructure dependencies.

Example:
    severity = Severity.HIGH
    if severity >= Severity.MEDIUM:
        print("Needs attention")
"""

from __future__ import annotations

from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError
from app.domain.common.constants import (
    SEVERITY_NONE,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)


@dataclass(frozen=True)
class Severity(ValueObject):
    """Immutable value object for severity levels.

    Attributes:
        value: The severity level (0-5).
    """

    value: int

    def __post_init__(self) -> None:
        """Validate the severity level."""
        if not isinstance(self.value, int):
            raise ValidationError("Severity", "Severity must be an integer")

        if self.value < SEVERITY_NONE or self.value > SEVERITY_CRITICAL:
            raise ValidationError(
                "Severity",
                f"Severity must be between {SEVERITY_NONE} and {SEVERITY_CRITICAL}"
            )

    @property
    def label(self) -> str:
        """Get the human-readable label."""
        labels = {
            SEVERITY_NONE: "None",
            SEVERITY_INFO: "Informational",
            SEVERITY_LOW: "Low",
            SEVERITY_MEDIUM: "Medium",
            SEVERITY_HIGH: "High",
            SEVERITY_CRITICAL: "Critical",
        }
        return labels.get(self.value, "Unknown")

    @property
    def is_none(self) -> bool:
        return self.value == SEVERITY_NONE

    @property
    def is_info(self) -> bool:
        return self.value == SEVERITY_INFO

    @property
    def is_low(self) -> bool:
        return self.value == SEVERITY_LOW

    @property
    def is_medium(self) -> bool:
        return self.value == SEVERITY_MEDIUM

    @property
    def is_high(self) -> bool:
        return self.value == SEVERITY_HIGH

    @property
    def is_critical(self) -> bool:
        return self.value == SEVERITY_CRITICAL

    @property
    def requires_immediate_action(self) -> bool:
        """Check if this severity requires immediate action."""
        return self.value >= SEVERITY_HIGH

    def __str__(self) -> str:
        return self.label

    def __repr__(self) -> str:
        return f"Severity({self.value})"

    def __lt__(self, other: Severity) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value < other.value

    def __le__(self, other: Severity) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value <= other.value

    def __gt__(self, other: Severity) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value > other.value

    def __ge__(self, other: Severity) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.value >= other.value

    @classmethod
    def none(cls) -> Severity:
        return cls(SEVERITY_NONE)

    @classmethod
    def info(cls) -> Severity:
        return cls(SEVERITY_INFO)

    @classmethod
    def low(cls) -> Severity:
        return cls(SEVERITY_LOW)

    @classmethod
    def medium(cls) -> Severity:
        return cls(SEVERITY_MEDIUM)

    @classmethod
    def high(cls) -> Severity:
        return cls(SEVERITY_HIGH)

    @classmethod
    def critical(cls) -> Severity:
        return cls(SEVERITY_CRITICAL)
