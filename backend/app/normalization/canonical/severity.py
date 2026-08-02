"""Severity Model for Sentinel SIEM.

Canonical severity definitions.
"""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """Canonical severity levels.

    All scanner severities must map to these levels.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"

    @property
    def numeric_value(self) -> int:
        """Get numeric severity value.

        Returns:
            Numeric value (higher = more severe).
        """
        values = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
            Severity.UNKNOWN: 0,
        }
        return values[self]

    @property
    def display_name(self) -> str:
        """Get display name.

        Returns:
            Human-readable name.
        """
        return self.value.capitalize()

    def is_at_least(self, other: Severity) -> bool:
        """Check if severity is at least as severe as other.

        Args:
            other: Other severity.

        Returns:
            True if at least as severe.
        """
        return self.numeric_value >= other.numeric_value

    def is_at_most(self, other: Severity) -> bool:
        """Check if severity is at most as severe as other.

        Args:
            other: Other severity.

        Returns:
            True if at most as severe.
        """
        return self.numeric_value <= other.numeric_value

    @classmethod
    def from_string(cls, value: str) -> Severity:
        """Create from string.

        Args:
            value: Severity string.

        Returns:
            Severity level.
        """
        mapping = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "low": cls.LOW,
            "informational": cls.INFORMATIONAL,
            "info": cls.INFORMATIONAL,
            "unknown": cls.UNKNOWN,
        }
        return mapping.get(value.lower(), cls.UNKNOWN)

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
