"""Deduplicator for Sentinel SIEM Correlation Engine.

Finding deduplication engine.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlation_group import CorrelationGroup
from app.correlation.scoring.similarity import SimilarityScorer

logger = structlog.get_logger()


class FindingDeduplicator:
    """Finding deduplicator.

    Deduplicates findings within correlation groups.

    Example:
        deduplicator = FindingDeduplicator()
        deduplicated = deduplicator.deduplicate(group)
    """

    def __init__(
        self,
        similarity_threshold: float = 0.8,
        similarity_scorer: SimilarityScorer | None = None,
    ) -> None:
        """Initialize deduplicator.

        Args:
            similarity_threshold: Minimum similarity for deduplication.
            similarity_scorer: Similarity scorer.
        """
        self._threshold = similarity_threshold
        self._scorer = similarity_scorer or SimilarityScorer()

    @property
    def threshold(self) -> float:
        """Get threshold."""
        return self._threshold

    def deduplicate(
        self,
        group: CorrelationGroup,
    ) -> CorrelationGroup:
        """Deduplicate findings in group.

        Args:
            group: Correlation group.

        Returns:
            Deduplicated group.
        """
        if not group.has_findings or group.finding_count <= 1:
            return group

        # Find duplicates
        duplicates = self.find_duplicates(group.findings)

        # Remove duplicates (keep first occurrence)
        duplicate_ids = set()
        for dup_group in duplicates:
            for finding_id in dup_group[1:]:
                duplicate_ids.add(finding_id)

        # Filter findings
        deduplicated_findings = [
            f for f in group.findings
            if f.finding_id not in duplicate_ids
        ]

        logger.info(
            "deduplication_complete",
            group_id=group.group_id,
            original_count=group.finding_count,
            deduplicated_count=len(deduplicated_findings),
            duplicates_removed=len(duplicate_ids),
        )

        return CorrelationGroup(
            group_id=group.group_id,
            findings=deduplicated_findings,
            group_key=group.group_key,
            group_type=group.group_type,
            created_at=group.created_at,
        )

    def find_duplicates(
        self,
        findings: list[CanonicalFinding],
    ) -> list[list[str]]:
        """Find duplicate findings.

        Args:
            findings: Findings.

        Returns:
            List of duplicate groups (finding IDs).
        """
        if len(findings) <= 1:
            return []

        # Build similarity matrix
        n = len(findings)
        visited = set()
        duplicate_groups = []

        for i in range(n):
            if findings[i].finding_id in visited:
                continue

            group = [findings[i].finding_id]
            visited.add(findings[i].finding_id)

            for j in range(i + 1, n):
                if findings[j].finding_id in visited:
                    continue

                similarity = self._scorer.calculate_similarity(
                    findings[i], findings[j]
                )

                if similarity >= self._threshold:
                    group.append(findings[j].finding_id)
                    visited.add(findings[j].finding_id)

            if len(group) > 1:
                duplicate_groups.append(group)

        return duplicate_groups

    def is_duplicate(
        self,
        finding_a: CanonicalFinding,
        finding_b: CanonicalFinding,
    ) -> bool:
        """Check if two findings are duplicates.

        Args:
            finding_a: First finding.
            finding_b: Second finding.

        Returns:
            True if duplicates.
        """
        similarity = self._scorer.calculate_similarity(finding_a, finding_b)
        return similarity >= self._threshold

    def get_deduplication_stats(
        self,
        findings: list[CanonicalFinding],
    ) -> dict[str, Any]:
        """Get deduplication statistics.

        Args:
            findings: Findings.

        Returns:
            Statistics.
        """
        duplicates = self.find_duplicates(findings)

        total_duplicates = sum(len(group) - 1 for group in duplicates)

        return {
            "total_findings": len(findings),
            "duplicate_groups": len(duplicates),
            "total_duplicates": total_duplicates,
            "unique_findings": len(findings) - total_duplicates,
            "deduplication_rate": total_duplicates / len(findings) if findings else 0.0,
        }
