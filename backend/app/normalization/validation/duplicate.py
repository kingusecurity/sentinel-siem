"""Duplicate Detector for Sentinel SIEM.

Duplicate detection for normalized findings.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.finding import CanonicalFinding

logger = structlog.get_logger()


class DuplicateDetector:
    """Duplicate detector.

    Detects duplicate findings.

    Example:
        detector = DuplicateDetector()
        duplicates = detector.find_duplicates(findings)
    """

    def __init__(
        self,
        similarity_threshold: float = 0.8,
    ) -> None:
        """Initialize detector.

        Args:
            similarity_threshold: Threshold for similarity matching.
        """
        self._threshold = similarity_threshold

    def find_duplicates(
        self,
        findings: list[CanonicalFinding],
    ) -> list[list[CanonicalFinding]]:
        """Find duplicate findings.

        Args:
            findings: List of findings.

        Returns:
            List of duplicate groups.
        """
        if not findings:
            return []

        # Group by scanner_id
        by_scanner: dict[str, list[CanonicalFinding]] = {}
        for finding in findings:
            scanner_id = finding.scanner_id
            if scanner_id not in by_scanner:
                by_scanner[scanner_id] = []
            by_scanner[scanner_id].append(finding)

        # Find duplicates within each scanner group
        duplicate_groups = []
        for scanner_id, scanner_findings in by_scanner.items():
            groups = self._find_duplicates_in_group(scanner_findings)
            duplicate_groups.extend(groups)

        return duplicate_groups

    def _find_duplicates_in_group(
        self,
        findings: list[CanonicalFinding],
    ) -> list[list[CanonicalFinding]]:
        """Find duplicates within a group.

        Args:
            findings: List of findings from same scanner.

        Returns:
            List of duplicate groups.
        """
        if not findings:
            return []

        # Track visited
        visited = set()
        groups = []

        for i, finding_i in enumerate(findings):
            if i in visited:
                continue

            # Start new group
            group = [finding_i]
            visited.add(i)

            for j, finding_j in enumerate(findings):
                if j in visited:
                    continue

                if self._are_duplicates(finding_i, finding_j):
                    group.append(finding_j)
                    visited.add(j)

            if len(group) > 1:
                groups.append(group)

        return groups

    def _are_duplicates(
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
        # Same scanner
        if finding_a.scanner_id != finding_b.scanner_id:
            return False

        # Same title
        if finding_a.title == finding_b.title:
            return True

        # Similar title
        similarity = self._calculate_similarity(
            finding_a.title,
            finding_b.title,
        )
        if similarity >= self._threshold:
            return True

        # Same target and category
        if (finding_a.category == finding_b.category and
                finding_a.category is not None):
            return True

        return False

    def _calculate_similarity(
        self,
        text_a: str,
        text_b: str,
    ) -> float:
        """Calculate text similarity.

        Args:
            text_a: First text.
            text_b: Second text.

        Returns:
            Similarity score (0-1).
        """
        if not text_a or not text_b:
            return 0.0

        # Simple Jaccard similarity
        set_a = set(text_a.lower().split())
        set_b = set(text_b.lower().split())

        if not set_a or not set_b:
            return 0.0

        intersection = set_a & set_b
        union = set_a | set_b

        return len(intersection) / len(union)

    def deduplicate(
        self,
        findings: list[CanonicalFinding],
    ) -> list[CanonicalFinding]:
        """Remove duplicates from findings.

        Args:
            findings: List of findings.

        Returns:
            Deduplicated findings.
        """
        if not findings:
            return []

        # Find duplicate groups
        groups = self.find_duplicates(findings)

        # Extract unique IDs from duplicate groups
        duplicate_ids = set()
        for group in groups:
            # Keep first, mark rest as duplicates
            for finding in group[1:]:
                duplicate_ids.add(finding.finding_id)

        # Filter out duplicates
        return [f for f in findings if f.finding_id not in duplicate_ids]

    def get_statistics(
        self,
        findings: list[CanonicalFinding],
    ) -> dict[str, Any]:
        """Get duplicate statistics.

        Args:
            findings: List of findings.

        Returns:
            Statistics.
        """
        groups = self.find_duplicates(findings)

        total_duplicates = sum(len(group) - 1 for group in groups)

        return {
            "total_findings": len(findings),
            "duplicate_groups": len(groups),
            "total_duplicates": total_duplicates,
            "unique_findings": len(findings) - total_duplicates,
        }
