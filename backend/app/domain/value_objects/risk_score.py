"""RiskScore value object for Sentinel SIEM.

Immutable value object for risk scores with business logic.
No infrastructure dependencies.

Example:
    score = RiskScore(85.5)
    if score.is_high:
        print("High risk")
"""

from __future__ import annotations

from dataclasses import dataclass

from app.domain.common.value_object import ValueObject
from app.domain.common.exceptions import ValidationError
from app.domain.common.constants import (
    RISK_SCORE_MIN,
    RISK_SCORE_MAX,
    RISK_SCORE_LOW,
    RISK_SCORE_MEDIUM,
    RISK_SCORE_HIGH,
    RISK_SCORE_CRITICAL,
)


@dataclass(frozen=True)
class RiskScore(ValueObject):
    """Immutable value object for risk scores.

    Attributes:
        value: The risk score (0.0-100.0).
    """

    value: float

    def __post_init__(self) -> None:
        """Validate the risk score."""
        if not isinstance(self.value, (int, float)):
            raise ValidationError("RiskScore", "Risk score must be a number")

        if self.value < RISK_SCORE_MIN or self.value > RISK_SCORE_MAX:
            raise ValidationError(
                "RiskScore",
                f"Risk score must be between {RISK_SCORE_MIN} and {RISK_SCORE_MAX}"
            )

    @property
    def level(self) -> str:
        """Get the risk level label."""
        if self.value < RISK_SCORE_LOW:
            return "Low"
        elif self.value < RISK_SCORE_MEDIUM:
            return "Medium"
        elif self.value < RISK_SCORE_HIGH:
            return "High"
        else:
            return "Critical"

    @property
    def is_low(self) -> bool:
        return self.value < RISK_SCORE_LOW

    @property
    def is_medium(self) -> bool:
        return RISK_SCORE_LOW <= self.value < RISK_SCORE_MEDIUM

    @property
    def is_high(self) -> bool:
        return RISK_SCORE_MEDIUM <= self.value < RISK_SCORE_CRITICAL

    @property
    def is_critical(self) -> bool:
        return self.value >= RISK_SCORE_CRITICAL

    @property
    def requires_mitigation(self) -> bool:
        """Check if this risk score requires mitigation."""
        return self.value >= RISK_SCORE_HIGH

    def __str__(self) -> str:
        return f"{self.value:.1f}"

    def __repr__(self) -> str:
        return f"RiskScore({self.value})"

    def __lt__(self, other: RiskScore) -> bool:
        if not isinstance(other, RiskScore):
            return NotImplemented
        return self.value < other.value

    def __le__(self, other: RiskScore) -> bool:
        if not isinstance(other, RiskScore):
            return NotImplemented
        return self.value <= other.value

    def __gt__(self, other: RiskScore) -> bool:
        if not isinstance(other, RiskScore):
            return NotImplemented
        return self.value > other.value

    def __ge__(self, other: RiskScore) -> bool:
        if not isinstance(other, RiskScore):
            return NotImplemented
        return self.value >= other.value

    def __add__(self, other: RiskScore) -> RiskScore:
        """Add two risk scores (capped at 100.0)."""
        if not isinstance(other, RiskScore):
            return NotImplemented
        new_value = min(self.value + other.value, RISK_SCORE_MAX)
        return RiskScore(new_value)

    def __mul__(self, factor: float) -> RiskScore:
        """Multiply risk score by a factor (capped at 100.0)."""
        new_value = min(self.value * factor, RISK_SCORE_MAX)
        return RiskScore(new_value)

    @classmethod
    def zero(cls) -> RiskScore:
        return cls(RISK_SCORE_MIN)

    @classmethod
    def maximum(cls) -> RiskScore:
        return cls(RISK_SCORE_MAX)
