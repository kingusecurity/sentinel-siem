"""Severity Mapper for Sentinel SIEM.

Severity level mapping and normalization.
"""

from __future__ import annotations

import structlog

from app.normalization.canonical.severity import Severity

logger = structlog.get_logger()


class SeverityMapper:
    """Severity mapper.

    Maps scanner-specific severity levels to canonical severity.

    Example:
        mapper = SeverityMapper()
        severity = mapper.map("high")
    """

    # Standard severity mappings
    STANDARD_MAP: dict[str, Severity] = {
        # Numeric scales (1-5, 1-10)
        "1": Severity.INFORMATIONAL,
        "2": Severity.LOW,
        "3": Severity.MEDIUM,
        "4": Severity.HIGH,
        "5": Severity.CRITICAL,
        "6": Severity.MEDIUM,
        "7": Severity.HIGH,
        "8": Severity.HIGH,
        "9": Severity.CRITICAL,
        "10": Severity.CRITICAL,
        # Text severity levels
        "info": Severity.INFORMATIONAL,
        "informational": Severity.INFORMATIONAL,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "medium-high": Severity.HIGH,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
        "severe": Severity.CRITICAL,
        "fatal": Severity.CRITICAL,
        "unknown": Severity.UNKNOWN,
        "none": Severity.INFORMATIONAL,
        # CVSS score ranges
        "0.0-3.9": Severity.LOW,
        "4.0-6.9": Severity.MEDIUM,
        "7.0-8.9": Severity.HIGH,
        "9.0-10.0": Severity.CRITICAL,
    }

    def __init__(self, custom_map: dict[str, Severity] | None = None) -> None:
        """Initialize mapper.

        Args:
            custom_map: Custom severity mappings.
        """
        self._map = {**self.STANDARD_MAP}
        if custom_map:
            self._map.update(custom_map)

    def map(self, severity: str | int | float | None) -> Severity:
        """Map severity to canonical level.

        Args:
            severity: Severity value.

        Returns:
            Canonical severity level.
        """
        if severity is None:
            return Severity.UNKNOWN

        # Convert to string for mapping
        severity_str = str(severity).strip().lower()

        # Direct lookup
        if severity_str in self._map:
            return self._map[severity_str]

        # Try numeric conversion
        try:
            numeric_value = float(severity_str)
            return self._map_numeric(numeric_value)
        except ValueError:
            pass

        # Try partial matching
        for key, value in self._map.items():
            if severity_str in key or key in severity_str:
                return value

        logger.warning(
            "unknown_severity",
            severity=severity,
        )
        return Severity.UNKNOWN

    def _map_numeric(self, value: float) -> Severity:
        """Map numeric severity value.

        Args:
            value: Numeric value.

        Returns:
            Canonical severity level.
        """
        if value < 0:
            return Severity.UNKNOWN
        elif value < 4.0:
            return Severity.LOW
        elif value < 7.0:
            return Severity.MEDIUM
        elif value < 9.0:
            return Severity.HIGH
        else:
            return Severity.CRITICAL

    def get_severity_color(self, severity: Severity) -> str:
        """Get color for severity level.

        Args:
            severity: Severity level.

        Returns:
            Hex color code.
        """
        color_map = {
            Severity.CRITICAL: "#9b59b6",
            Severity.HIGH: "#e74c3c",
            Severity.MEDIUM: "#f39c12",
            Severity.LOW: "#3498db",
            Severity.INFORMATIONAL: "#95a5a6",
            Severity.UNKNOWN: "#bdc3c7",
        }
        return color_map.get(severity, "#bdc3c7")

    def get_severity_rank(self, severity: Severity) -> int:
        """Get numeric rank for severity level.

        Args:
            severity: Severity level.

        Returns:
            Numeric rank.
        """
        rank_map = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFORMATIONAL: 1,
            Severity.UNKNOWN: 0,
        }
        return rank_map.get(severity, 0)
