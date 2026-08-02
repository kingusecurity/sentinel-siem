"""Confidence Model for Sentinel SIEM Correlation Engine.

Confidence scoring for correlated findings.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ConfidenceScore:
    """Immutable confidence score.

    Represents the confidence level of a correlated finding.

    Attributes:
        score: Numeric score (0.0 - 1.0).
        level: Confidence level.
        factors: Contributing factors.
        weights: Weights used.
    """

    score: float = 0.0
    level: str = "unknown"
    factors: dict[str, float] = field(default_factory=dict)
    weights: dict[str, float] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Validate after initialization."""
        if not 0.0 <= self.score <= 1.0:
            raise ValueError(f"Score must be between 0.0 and 1.0, got {self.score}")

    @property
    def is_high(self) -> bool:
        """Check if high confidence."""
        return self.score >= 0.8

    @property
    def is_medium(self) -> bool:
        """Check if medium confidence."""
        return 0.5 <= self.score < 0.8

    @property
    def is_low(self) -> bool:
        """Check if low confidence."""
        return self.score < 0.5

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "score": self.score,
            "level": self.level,
            "factors": self.factors,
            "weights": self.weights,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConfidenceScore:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ConfidenceScore instance.
        """
        return cls(
            score=data.get("score", 0.0),
            level=data.get("level", "unknown"),
            factors=data.get("factors", {}),
            weights=data.get("weights", {}),
        )
