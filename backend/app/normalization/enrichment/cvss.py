"""CVSS Enricher for Sentinel SIEM.

CVSS-based enrichment for normalized findings.
"""

from __future__ import annotations

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.mapping.severity_mapper import SeverityMapper

logger = structlog.get_logger()


class CVSSEnricher:
    """CVSS enricher.

    Enriches findings based on CVSS scores.

    Example:
        enricher = CVSSEnricher()
        enriched = await enricher.enrich(finding)
    """

    def __init__(self) -> None:
        """Initialize enricher."""
        self._severity_mapper = SeverityMapper()

    async def enrich(self, finding: CanonicalFinding) -> CanonicalFinding:
        """Enrich finding with CVSS data.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        # Enrich based on CVSS score
        if finding.cvss_score is not None:
            # Update severity based on CVSS score
            if finding.severity == Severity.UNKNOWN or finding.severity is None:
                finding.severity = self._map_cvss_to_severity(finding.cvss_score)

            # Add CVSS tag
            if "cvss" not in finding.tags:
                finding.tags.append("cvss")

            # Add CVSS range tag
            cvss_range = self._get_cvss_range(finding.cvss_score)
            if cvss_range:
                finding.tags.append(f"cvss:{cvss_range}")

        return finding

    def _map_cvss_to_severity(self, score: float) -> Severity:
        """Map CVSS score to severity.

        Args:
            score: CVSS score.

        Returns:
            Severity level.
        """
        if score < 0:
            return Severity.UNKNOWN
        elif score < 4.0:
            return Severity.LOW
        elif score < 7.0:
            return Severity.MEDIUM
        elif score < 9.0:
            return Severity.HIGH
        else:
            return Severity.CRITICAL

    def _get_cvss_range(self, score: float) -> str:
        """Get CVSS range label.

        Args:
            score: CVSS score.

        Returns:
            Range label.
        """
        if score < 4.0:
            return "low"
        elif score < 7.0:
            return "medium"
        elif score < 9.0:
            return "high"
        else:
            return "critical"

    def calculate_severity_from_cvss(self, score: float) -> Severity:
        """Calculate severity from CVSS score.

        Args:
            score: CVSS score.

        Returns:
            Severity level.
        """
        return self._map_cvss_to_severity(score)

    def get_cvss_severity_label(self, score: float) -> str:
        """Get CVSS severity label.

        Args:
            score: CVSS score.

        Returns:
            Severity label.
        """
        severity = self._map_cvss_to_severity(score)
        return severity.value
