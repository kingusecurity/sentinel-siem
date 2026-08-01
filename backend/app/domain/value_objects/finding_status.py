"""FindingStatus value object for Sentinel SIEM.

Immutable value object for finding status with lifecycle logic.
No infrastructure dependencies.

Example:
    status = FindingStatus.OPEN
    if status.is_actionable:
        print("Needs investigation")
"""

from __future__ import annotations

from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError


@dataclass(frozen=True)
class FindingStatus(ValueObject):
    """Immutable value object for finding status.

    Attributes:
        value: The status string.
        is_terminal: Whether this status is terminal.
    """

    value: str
    is_terminal: bool

    def __post_init__(self) -> None:
        """Validate the finding status."""
        if not self.value:
            raise ValidationError("FindingStatus", "Status cannot be empty")

        if len(self.value) > 50:
            raise ValidationError("FindingStatus", "Status too long")

        # Normalize to uppercase
        object.__setattr__(self, "value", self.value.upper().strip())

    @property
    def is_open(self) -> bool:
        return self.value == "OPEN"

    @property
    def is_in_progress(self) -> bool:
        return self.value == "IN_PROGRESS"

    @property
    def is_resolved(self) -> bool:
        return self.value == "RESOLVED"

    @property
    def is_false_positive(self) -> bool:
        return self.value == "FALSE_POSITIVE"

    @property
    def is_accepted(self) -> bool:
        return self.value == "ACCEPTED"

    @property
    def is_actionable(self) -> bool:
        """Check if this status requires action."""
        return self.value in {"OPEN", "IN_PROGRESS"}

    @property
    def can_transition_to(self, new_status: FindingStatus) -> bool:
        """Check if transition to new status is allowed."""
        transitions = {
            "OPEN": {"IN_PROGRESS", "RESOLVED", "FALSE_POSITIVE", "ACCEPTED"},
            "IN_PROGRESS": {"RESOLVED", "FALSE_POSITIVE", "ACCEPTED", "OPEN"},
            "RESOLVED": set(),
            "FALSE_POSITIVE": set(),
            "ACCEPTED": set(),
        }
        return new_status.value in transitions.get(self.value, set())

    def __str__(self) -> str:
        return self.value

    def __repr__(self) -> str:
        return f"FindingStatus('{self.value}')"

    # Pre-defined statuses
    @classmethod
    def open(cls) -> FindingStatus:
        return cls("OPEN", is_terminal=False)

    @classmethod
    def in_progress(cls) -> FindingStatus:
        return cls("IN_PROGRESS", is_terminal=False)

    @classmethod
    def resolved(cls) -> FindingStatus:
        return cls("RESOLVED", is_terminal=True)

    @classmethod
    def false_positive(cls) -> FindingStatus:
        return cls("FALSE_POSITIVE", is_terminal=True)

    @classmethod
    def accepted(cls) -> FindingStatus:
        return cls("ACCEPTED", is_terminal=True)
