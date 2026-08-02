"""Scorer for Sentinel SIEM Correlation Engine.

Finding scoring engine.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.correlation.models.correlation_group import CorrelationGroup
from app.correlation.models.confidence import ConfidenceScore
from app.correlation.scoring.confidence import ConfidenceScorer
from app.correlation.scoring.severity import SeverityScorer

logger = structlog.get_logger()


class FindingScorer:
    """Finding scorer.

    Scores correlated findings.

    Example:
        scorer = FindingScorer()
        score = scorer.calculate_confidence(correlated_finding)
    """

    def __init__(
        self,
        confidence_scorer: ConfidenceScorer | None = None,
        severity_scorer: SeverityScorer | None = None,
    ) -> None:
        """Initialize scorer.

        Args:
            confidence_scorer: Confidence scorer.
            severity_scorer: Severity scorer.
        """
        self._confidence_scorer = confidence_scorer or ConfidenceScorer()
        self._severity_scorer = severity_scorer or SeverityScorer()

    def calculate_confidence(
        self,
        finding: CorrelatedFinding,
        source_findings: list[CanonicalFinding] | None = None,
    ) -> ConfidenceScore:
        """Calculate confidence score.

        Args:
            finding: Correlated finding.
            source_findings: Source findings.

        Returns:
            Confidence score.
        """
        return self._confidence_scorer.calculate(finding, source_findings)

    def calculate_severity(
        self,
        finding: CorrelatedFinding,
        source_findings: list[CanonicalFinding] | None = None,
    ) -> Severity:
        """Calculate unified severity.

        Args:
            finding: Correlated finding.
            source_findings: Source findings.

        Returns:
            Unified severity.
        """
        return self._severity_scorer.calculate(finding, source_findings)

    def score_group(
        self,
        group: CorrelationGroup,
    ) -> dict[str, Any]:
        """Score correlation group.

        Args:
            group: Correlation group.

        Returns:
            Scoring results.
        """
        if not group.has_findings:
            return {
                "confidence": 0.0,
                "severity": Severity.UNKNOWN.value,
                "scanner_count": 0,
                "finding_count": 0,
            }

        # Create temporary correlated finding
        temp_finding = CorrelatedFinding(
            title=group.findings[0].title,
            severity=group.findings[0].severity,
            scanner_sources=group.scanners,
        )

        confidence = self.calculate_confidence(temp_finding, group.findings)
        severity = self.calculate_severity(temp_finding, group.findings)

        return {
            "confidence": confidence.score,
            "confidence_level": confidence.level,
            "severity": severity.value,
            "scanner_count": group.scanner_count,
            "finding_count": group.finding_count,
        }
