"""Severity Scorer for Sentinel SIEM Correlation Engine.

Severity scoring for correlated findings.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.correlation.models.correlated_finding import CorrelatedFinding

logger = structlog.get_logger()


class SeverityScorer:
    """Severity scorer.

    Calculates unified severity for correlated findings.

    Example:
        scorer = SeverityScorer()
        severity = scorer.calculate(finding, findings)
    """

    SEVERITY_RANK = {
        Severity.CRITICAL: 5,
        Severity.HIGH: 4,
        Severity.MEDIUM: 3,
        Severity.LOW: 2,
        Severity.INFORMATIONAL: 1,
        Severity.UNKNOWN: 0,
    }

    def calculate(
        self,
        finding: CorrelatedFinding,
        findings: list[CanonicalFinding] | None = None,
    ) -> Severity:
        """Calculate unified severity.

        Args:
            finding: Correlated finding.
            findings: Original findings.

        Returns:
            Unified severity.
        """
        if not findings:
            return finding.severity

        # Get severity from each finding
        severities = [f.severity for f in findings if f.severity != Severity.UNKNOWN]

        if not severities:
            return Severity.UNKNOWN

        # Use highest severity
        max_severity = max(severities, key=lambda s: self.SEVERITY_RANK.get(s, 0))

        # Apply CVSS-based adjustment
        if finding.has_cvss:
            cvss_severity = self._severity_from_cvss(finding.cvss_score)
            # Use higher of the two
            if self.SEVERITY_RANK.get(cvss_severity, 0) > self.SEVERITY_RANK.get(max_severity, 0):
                max_severity = cvss_severity

        return max_severity

    def _severity_from_cvss(self, cvss_score: float | None) -> Severity:
        """Get severity from CVSS score.

        Args:
            cvss_score: CVSS score.

        Returns:
            Severity level.
        """
        if cvss_score is None:
            return Severity.UNKNOWN

        if cvss_score >= 9.0:
            return Severity.CRITICAL
        elif cvss_score >= 7.0:
            return Severity.HIGH
        elif cvss_score >= 4.0:
            return Severity.MEDIUM
        elif cvss_score >= 0.1:
            return Severity.LOW
        else:
            return Severity.INFORMATIONAL

    def merge_severities(
        self,
        severities: list[Severity],
    ) -> Severity:
        """Merge multiple severities.

        Args:
            severities: List of severities.

        Returns:
            Merged severity.
        """
        if not severities:
            return Severity.UNKNOWN

        # Use highest severity
        return max(severities, key=lambda s: self.SEVERITY_RANK.get(s, 0))

    def get_severity_rank(self, severity: Severity) -> int:
        """Get severity rank.

        Args:
            severity: Severity level.

        Returns:
            Numeric rank.
        """
        return self.SEVERITY_RANK.get(severity, 0)
