"""Confidence Model for Sentinel SIEM.

Canonical confidence definitions.
"""

from __future__ import annotations

from enum import Enum


class Confidence(str, Enum):
    """Canonical confidence levels.

    All scanner confidences must map to these levels.
    """

    CONFIRMED = "confirmed"
    PROBABLE = "probable"
    POSSIBLE = "possible"
    UNCERTAIN = "uncertain"
    UNKNOWN = "unknown"

    @property
    def numeric_value(self) -> int:
        """Get numeric confidence value.

        Returns:
            Numeric value (higher = more confident).
        """
        values = {
            Confidence.CONFIRMED: 5,
            Confidence.PROBABLE: 4,
            Confidence.POSSIBLE: 3,
            Confidence.UNCERTAIN: 2,
            Confidence.UNKNOWN: 1,
        }
        return values[self]

    @property
    def display_name(self) -> str:
        """Get display name.

        Returns:
            Human-readable name.
        """
        return self.value.capitalize()

    @property
    def percentage_range(self) -> tuple[int, int]:
        """Get percentage range.

        Returns:
            Tuple of (min, max) percentage.
        """
        ranges = {
            Confidence.CONFIRMED: (90, 100),
            Confidence.PROBABLE: (70, 89),
            Confidence.POSSIBLE: (40, 69),
            Confidence.UNCERTAIN: (10, 39),
            Confidence.UNKNOWN: (0, 9),
        }
        return ranges[self]

    @classmethod
    def from_string(cls, value: str) -> Confidence:
        """Create from string.

        Args:
            value: Confidence string.

        Returns:
            Confidence level.
        """
        mapping = {
            "confirmed": cls.CONFIRMED,
            "probable": cls.PROBABLE,
            "possible": cls.POSSIBLE,
            "uncertain": cls.UNCERTAIN,
            "unknown": cls.UNKNOWN,
        }
        return mapping.get(value.lower(), cls.UNKNOWN)

    @classmethod
    def from_percentage(cls, percentage: float) -> Confidence:
        """Create from percentage.

        Args:
            percentage: Confidence percentage (0-100).

        Returns:
            Confidence level.
        """
        if percentage >= 90:
            return cls.CONFIRMED
        elif percentage >= 70:
            return cls.PROBABLE
        elif percentage >= 40:
            return cls.POSSIBLE
        elif percentage >= 10:
            return cls.UNCERTAIN
        else:
            return cls.UNKNOWN

    def to_dict(self) -> dict[str, str]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "value": self.value,
            "display_name": self.display_name,
            "numeric_value": str(self.numeric_value),
        }
