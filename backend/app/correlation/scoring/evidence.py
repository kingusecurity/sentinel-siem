"""Evidence Scorer for Sentinel SIEM Correlation Engine.

Evidence quality scoring for correlated findings.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.evidence import Evidence
from app.correlation.models.evidence_bundle import EvidenceBundle

logger = structlog.get_logger()


class EvidenceScorer:
    """Evidence scorer.

    Scores evidence quality for correlation.

    Example:
        scorer = EvidenceScorer()
        score = scorer.score_bundle(evidence_bundle)
    """

    EVIDENCE_TYPE_WEIGHTS = {
        "port_scan": 0.8,
        "http_response": 0.7,
        "vulnerability_scan": 0.9,
        "exploit": 1.0,
        "banner": 0.6,
        "certificate": 0.7,
        "dns": 0.5,
        "whois": 0.4,
        "configuration": 0.6,
        "log_entry": 0.5,
    }

    def score_bundle(self, bundle: EvidenceBundle) -> float:
        """Score evidence bundle.

        Args:
            bundle: Evidence bundle.

        Returns:
            Quality score (0.0 - 1.0).
        """
        if not bundle.has_evidence:
            return 0.0

        scores = []
        for evidence in bundle.evidence:
            score = self.score_evidence(evidence)
            scores.append(score)

        # Weight by diversity
        diversity_bonus = min(0.2, bundle.source_count * 0.05)

        return min(1.0, (sum(scores) / len(scores)) + diversity_bonus)

    def score_evidence(self, evidence: Evidence) -> float:
        """Score individual evidence.

        Args:
            evidence: Evidence.

        Returns:
            Quality score (0.0 - 1.0).
        """
        score = 0.0

        # Type weight
        type_weight = self.EVIDENCE_TYPE_WEIGHTS.get(evidence.evidence_type, 0.5)
        score += type_weight * 0.4

        # Has raw data
        if evidence.has_raw_data:
            score += 0.2

        # Has structured data
        if evidence.has_structured_data:
            score += 0.2

        # Has source
        if evidence.source:
            score += 0.1

        # Has description
        if evidence.description:
            score += 0.1

        return min(1.0, score)

    def calculate_diversity(self, bundle: EvidenceBundle) -> float:
        """Calculate evidence diversity.

        Args:
            bundle: Evidence bundle.

        Returns:
            Diversity score (0.0 - 1.0).
        """
        if not bundle.has_evidence:
            return 0.0

        # Type diversity
        types = set(e.evidence_type for e in bundle.evidence)
        type_diversity = min(1.0, len(types) / 5.0)

        # Source diversity
        source_diversity = min(1.0, bundle.source_count / 3.0)

        return (type_diversity + source_diversity) / 2.0
