"""Confidence Scorer for Sentinel SIEM Correlation Engine.

Confidence scoring for correlated findings.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.correlation.models.confidence import ConfidenceScore

logger = structlog.get_logger()


class ConfidenceScorer:
    """Confidence scorer.

    Calculates confidence scores for correlated findings.

    Example:
        scorer = ConfidenceScorer()
        score = scorer.calculate(correlated_finding)
    """

    DEFAULT_WEIGHTS = {
        "scanner_count": 0.25,
        "evidence_quality": 0.20,
        "rule_strength": 0.15,
        "asset_context": 0.10,
        "reference_quality": 0.10,
        "severity_agreement": 0.10,
        "temporal_proximity": 0.10,
    }

    def __init__(
        self,
        weights: dict[str, float] | None = None,
    ) -> None:
        """Initialize scorer.

        Args:
            weights: Custom weights.
        """
        self._weights = weights or self.DEFAULT_WEIGHTS.copy()

    @property
    def weights(self) -> dict[str, float]:
        """Get weights."""
        return self._weights.copy()

    def calculate(
        self,
        finding: CorrelatedFinding,
        findings: list[CanonicalFinding] | None = None,
    ) -> ConfidenceScore:
        """Calculate confidence score.

        Args:
            finding: Correlated finding.
            findings: Original canonical findings.

        Returns:
            Confidence score.
        """
        factors = {}

        # Scanner count factor
        factors["scanner_count"] = self._score_scanner_count(finding)

        # Evidence quality factor
        factors["evidence_quality"] = self._score_evidence_quality(finding)

        # Rule strength factor
        factors["rule_strength"] = self._score_rule_strength(finding)

        # Asset context factor
        factors["asset_context"] = self._score_asset_context(finding)

        # Reference quality factor
        factors["reference_quality"] = self._score_reference_quality(finding)

        # Severity agreement factor
        factors["severity_agreement"] = self._score_severity_agreement(finding, findings)

        # Temporal proximity factor
        factors["temporal_proximity"] = self._score_temporal_proximity(finding)

        # Calculate weighted score
        total_score = sum(
            factors.get(k, 0.0) * self._weights.get(k, 0.0)
            for k in self._weights
        )

        # Determine level
        level = self._determine_level(total_score)

        return ConfidenceScore(
            score=min(1.0, max(0.0, total_score)),
            level=level,
            factors=factors,
            weights=self._weights,
        )

    def _score_scanner_count(self, finding: CorrelatedFinding) -> float:
        """Score scanner count.

        Args:
            finding: Correlated finding.

        Returns:
            Score (0.0 - 1.0).
        """
        scanner_count = finding.scanner_count
        if scanner_count >= 4:
            return 1.0
        elif scanner_count == 3:
            return 0.8
        elif scanner_count == 2:
            return 0.6
        else:
            return 0.3

    def _score_evidence_quality(self, finding: CorrelatedFinding) -> float:
        """Score evidence quality.

        Args:
            finding: Correlated finding.

        Returns:
            Score (0.0 - 1.0).
        """
        evidence_count = finding.evidence_bundle.total_count
        source_count = finding.evidence_bundle.source_count

        if evidence_count >= 5 and source_count >= 3:
            return 1.0
        elif evidence_count >= 3 and source_count >= 2:
            return 0.8
        elif evidence_count >= 2:
            return 0.6
        elif evidence_count >= 1:
            return 0.4
        else:
            return 0.0

    def _score_rule_strength(self, finding: CorrelatedFinding) -> float:
        """Score rule strength.

        Args:
            finding: Correlated finding.

        Returns:
            Score (0.0 - 1.0).
        """
        # CVE match is strongest
        if finding.has_cve:
            return 1.0
        # CWE match is strong
        if finding.has_cwe:
            return 0.8
        # CVSS match
        if finding.has_cvss:
            return 0.6
        # Evidence match
        if finding.has_evidence:
            return 0.4
        return 0.2

    def _score_asset_context(self, finding: CorrelatedFinding) -> float:
        """Score asset context.

        Args:
            finding: Correlated finding.

        Returns:
            Score (0.0 - 1.0).
        """
        asset = finding.affected_asset
        if asset.asset_id:
            return 0.8
        if asset.value:
            return 0.6
        return 0.3

    def _score_reference_quality(self, finding: CorrelatedFinding) -> float:
        """Score reference quality.

        Args:
            finding: Correlated finding.

        Returns:
            Score (0.0 - 1.0).
        """
        ref_count = len(finding.references)
        has_cve = finding.has_cve
        has_cwe = finding.has_cwe

        score = 0.0
        if has_cve:
            score += 0.5
        if has_cwe:
            score += 0.3
        if ref_count >= 3:
            score += 0.2
        elif ref_count >= 1:
            score += 0.1

        return min(1.0, score)

    def _score_severity_agreement(
        self,
        finding: CorrelatedFinding,
        findings: list[CanonicalFinding] | None,
    ) -> float:
        """Score severity agreement.

        Args:
            finding: Correlated finding.
            findings: Original findings.

        Returns:
            Score (0.0 - 1.0).
        """
        if not findings:
            return 0.5

        # Count severity agreement
        target_severity = finding.severity
        agreement_count = sum(
            1 for f in findings if f.severity == target_severity
        )
        total = len(findings)

        if total == 0:
            return 0.5

        return agreement_count / total

    def _score_temporal_proximity(self, finding: CorrelatedFinding) -> float:
        """Score temporal proximity.

        Args:
            finding: Correlated finding.

        Returns:
            Score (0.0 - 1.0).
        """
        timeline = finding.discovery_timeline
        if len(timeline) < 2:
            return 0.5

        # Calculate time span
        earliest = min(timeline)
        latest = max(timeline)
        span_hours = (latest - earliest).total_seconds() / 3600

        # Score based on span (closer is better)
        if span_hours <= 1:
            return 1.0
        elif span_hours <= 24:
            return 0.8
        elif span_hours <= 168:  # 1 week
            return 0.6
        elif span_hours <= 720:  # 1 month
            return 0.4
        else:
            return 0.2

    def _determine_level(self, score: float) -> str:
        """Determine confidence level.

        Args:
            score: Numeric score.

        Returns:
            Level string.
        """
        if score >= 0.8:
            return "high"
        elif score >= 0.6:
            return "medium"
        elif score >= 0.4:
            return "low"
        else:
            return "very_low"
