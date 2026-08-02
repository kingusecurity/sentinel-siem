"""Similarity Scorer for Sentinel SIEM Correlation Engine.

Similarity scoring for finding comparison.
"""

from __future__ import annotations

import re
from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding

logger = structlog.get_logger()


class SimilarityScorer:
    """Similarity scorer.

    Calculates similarity between findings.

    Example:
        scorer = SimilarityScorer()
        score = scorer.calculate_similarity(finding_a, finding_b)
    """

    def __init__(
        self,
        title_weight: float = 0.3,
        description_weight: float = 0.2,
        service_weight: float = 0.15,
        port_weight: float = 0.15,
        evidence_weight: float = 0.2,
    ) -> None:
        """Initialize scorer.

        Args:
            title_weight: Title similarity weight.
            description_weight: Description similarity weight.
            service_weight: Service similarity weight.
            port_weight: Port similarity weight.
            evidence_weight: Evidence similarity weight.
        """
        self._title_weight = title_weight
        self._description_weight = description_weight
        self._service_weight = service_weight
        self._port_weight = port_weight
        self._evidence_weight = evidence_weight

    def calculate_similarity(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> float:
        """Calculate similarity between findings.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Similarity score (0.0 - 1.0).
        """
        scores = {}

        # Title similarity
        scores["title"] = self._title_similarity(finding_a.title, finding_b.title)

        # Description similarity
        scores["description"] = self._description_similarity(
            finding_a.description, finding_b.description
        )

        # Service similarity
        scores["service"] = self._service_similarity(
            finding_a.affected_service, finding_b.affected_service
        )

        # Port similarity
        scores["port"] = self._port_similarity(
            finding_a.affected_port, finding_b.affected_port
        )

        # Evidence similarity
        scores["evidence"] = self._evidence_similarity(finding_a, finding_b)

        # Weighted sum
        weighted_score = (
            scores["title"] * self._title_weight
            + scores["description"] * self._description_weight
            + scores["service"] * self._service_weight
            + scores["port"] * self._port_weight
            + scores["evidence"] * self._evidence_weight
        )

        return min(1.0, weighted_score)

    def _title_similarity(self, title_a: str, title_b: str) -> float:
        """Calculate title similarity.

        Args:
            title_a: First title.
            title_b: Second title.

        Returns:
            Similarity score.
        """
        if not title_a or not title_b:
            return 0.0

        # Normalize
        norm_a = self._normalize_text(title_a)
        norm_b = self._normalize_text(title_b)

        if norm_a == norm_b:
            return 1.0

        # Jaccard similarity
        set_a = set(norm_a.split())
        set_b = set(norm_b.split())

        if not set_a or not set_b:
            return 0.0

        intersection = set_a & set_b
        union = set_a | set_b

        return len(intersection) / len(union)

    def _description_similarity(self, desc_a: str, desc_b: str) -> float:
        """Calculate description similarity.

        Args:
            desc_a: First description.
            desc_b: Second description.

        Returns:
            Similarity score.
        """
        if not desc_a or not desc_b:
            return 0.0

        # Normalize
        norm_a = self._normalize_text(desc_a)
        norm_b = self._normalize_text(desc_b)

        if norm_a == norm_b:
            return 1.0

        # Trigram similarity
        trigrams_a = self._get_trigrams(norm_a)
        trigrams_b = self._get_trigrams(norm_b)

        if not trigrams_a or not trigrams_b:
            return 0.0

        intersection = trigrams_a & trigrams_b
        union = trigrams_a | trigrams_b

        return len(intersection) / len(union)

    def _service_similarity(self, service_a: str, service_b: str) -> float:
        """Calculate service similarity.

        Args:
            service_a: First service.
            service_b: Second service.

        Returns:
            Similarity score.
        """
        if not service_a or not service_b:
            return 0.0

        norm_a = service_a.lower().strip()
        norm_b = service_b.lower().strip()

        if norm_a == norm_b:
            return 1.0

        # Partial match
        if norm_a in norm_b or norm_b in norm_a:
            return 0.7

        return 0.0

    def _port_similarity(self, port_a: int | None, port_b: int | None) -> float:
        """Calculate port similarity.

        Args:
            port_a: First port.
            port_b: Second port.

        Returns:
            Similarity score.
        """
        if port_a is None or port_b is None:
            return 0.0

        if port_a == port_b:
            return 1.0

        # Same port range
        if self._same_port_range(port_a, port_b):
            return 0.5

        return 0.0

    def _evidence_similarity(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> float:
        """Calculate evidence similarity.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            Similarity score.
        """
        if not finding_a.evidence or not finding_b.evidence:
            return 0.0

        # Compare evidence types
        types_a = set(e.evidence_type for e in finding_a.evidence)
        types_b = set(e.evidence_type for e in finding_b.evidence)

        if not types_a or not types_b:
            return 0.0

        type_intersection = types_a & types_b
        type_union = types_a | types_b

        type_similarity = len(type_intersection) / len(type_union) if type_union else 0.0

        # Compare evidence sources
        sources_a = set(e.source for e in finding_a.evidence if e.source)
        sources_b = set(e.source for e in finding_b.evidence if e.source)

        if sources_a and sources_b:
            source_intersection = sources_a & sources_b
            source_union = sources_a | sources_b
            source_similarity = len(source_intersection) / len(source_union) if source_union else 0.0
        else:
            source_similarity = 0.0

        return (type_similarity + source_similarity) / 2.0

    def _normalize_text(self, text: str) -> str:
        """Normalize text for comparison.

        Args:
            text: Input text.

        Returns:
            Normalized text.
        """
        # Lowercase
        text = text.lower()
        # Remove special characters
        text = re.sub(r'[^\w\s]', ' ', text)
        # Remove extra whitespace
        text = re.sub(r'\s+', ' ', text).strip()
        return text

    def _get_trigrams(self, text: str) -> set[str]:
        """Get trigrams from text.

        Args:
            text: Input text.

        Returns:
            Set of trigrams.
        """
        if len(text) < 3:
            return {text}

        return {text[i:i+3] for i in range(len(text) - 2)}

    def _same_port_range(self, port_a: int, port_b: int) -> bool:
        """Check if ports are in same range.

        Args:
            port_a: First port.
            port_b: Second port.

        Returns:
            True if same range.
        """
        # Well-known ports
        if port_a <= 1023 and port_b <= 1023:
            return True
        # Registered ports
        if 1024 <= port_a <= 49151 and 1024 <= port_b <= 49151:
            return True
        # Dynamic ports
        if port_a >= 49152 and port_b >= 49152:
            return True
        return False
