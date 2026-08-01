"""Severity Calculation Domain Service for Sentinel SIEM.

Pure business logic for calculating severity levels.
No infrastructure dependencies.

Example:
    service = SeverityCalculationService()
    severity = service.calculate_severity(cvss_score=8.5)
"""

from __future__ import annotations

from app.domain.value_objects.severity import Severity
from app.domain.common.constants import (
    SEVERITY_NONE,
    SEVERITY_INFO,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
)


class SeverityCalculationService:
    """Domain service for severity calculation.

    Calculates severity levels based on various factors
    like CVSS scores, exploitability, and impact.

    Business Rules:
    - Severity is based on CVSS base score
    - Exploitability increases severity
    - Asset criticality increases severity
    - Business impact affects final severity
    """

    # CVSS score thresholds
    CVSS_THRESHOLDS = {
        SEVERITY_NONE: 0.0,
        SEVERITY_INFO: 0.1,
        SEVERITY_LOW: 3.9,
        SEVERITY_MEDIUM: 6.9,
        SEVERITY_HIGH: 8.9,
        SEVERITY_CRITICAL: 10.0,
    }

    def calculate_severity(
        self,
        cvss_score: float | None = None,
        exploitability: float = 0.0,
        asset_criticality: float = 0.0,
        business_impact: float = 0.0,
    ) -> Severity:
        """Calculate severity based on multiple factors.

        Args:
            cvss_score: CVSS base score (0.0-10.0).
            exploitability: Exploitability factor (0.0-1.0).
            asset_criticality: Asset criticality (0.0-1.0).
            business_impact: Business impact (0.0-1.0).

        Returns:
            Calculated severity level.
        """
        if cvss_score is None:
            return Severity.none()

        # Base severity from CVSS
        base_severity = self._cvss_to_severity(cvss_score)

        # Adjust based on factors
        adjusted_score = cvss_score

        # Exploitability can increase severity
        if exploitability > 0.7:
            adjusted_score += 1.0

        # Critical assets increase severity
        if asset_criticality > 0.8:
            adjusted_score += 0.5

        # High business impact increases severity
        if business_impact > 0.7:
            adjusted_score += 0.5

        # Cap at 10.0
        adjusted_score = min(adjusted_score, 10.0)

        # Convert adjusted score to severity
        return self._score_to_severity(adjusted_score)

    def _cvss_to_severity(self, cvss_score: float) -> Severity:
        """Convert CVSS score to severity."""
        return self._score_to_severity(cvss_score)

    def _score_to_severity(self, score: float) -> Severity:
        """Convert a numeric score to severity."""
        if score <= 0.0:
            return Severity.none()
        elif score < 3.9:
            return Severity.low()
        elif score < 6.9:
            return Severity.medium()
        elif score < 8.9:
            return Severity.high()
        else:
            return Severity.critical()

    def calculate_cvss_severity(self, cvss_score: float) -> Severity:
        """Calculate severity from CVSS score only.

        Args:
            cvss_score: CVSS base score (0.0-10.0).

        Returns:
            Severity level.
        """
        if cvss_score < 0.0 or cvss_score > 10.0:
            raise ValueError("CVSS score must be between 0.0 and 10.0")

        return self._score_to_severity(cvss_score)

    def get_severity_label(self, severity: Severity) -> str:
        """Get human-readable severity label.

        Args:
            severity: The severity level.

        Returns:
            Severity label string.
        """
        return severity.label

    def is_more_severe(self, severity1: Severity, severity2: Severity) -> bool:
        """Check if severity1 is more severe than severity2.

        Args:
            severity1: First severity.
            severity2: Second severity.

        Returns:
            True if severity1 is more severe.
        """
        return severity1 > severity2
