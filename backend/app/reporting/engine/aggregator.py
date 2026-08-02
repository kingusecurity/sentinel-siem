"""Aggregator for Sentinel SIEM Reporting Engine.

Data aggregation.
"""

from __future__ import annotations

from typing import Any
from collections import defaultdict

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.correlation.models.correlated_finding import CorrelatedFinding

logger = structlog.get_logger()


class DataAggregator:
    """Data aggregator.

    Aggregates data for reports.

    Example:
        aggregator = DataAggregator()
        stats = aggregator.aggregate_findings(findings)
    """

    def __init__(self) -> None:
        """Initialize aggregator."""
        pass

    def aggregate_findings(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> dict[str, Any]:
        """Aggregate findings.

        Args:
            findings: Findings.

        Returns:
            Aggregated data.
        """
        if not findings:
            return self._empty_aggregation()

        # Determine finding type
        sample = findings[0]
        if isinstance(sample, CorrelatedFinding):
            return self._aggregate_correlated(findings)
        else:
            return self._aggregate_canonical(findings)

    def _aggregate_canonical(
        self,
        findings: list[CanonicalFinding],
    ) -> dict[str, Any]:
        """Aggregate canonical findings.

        Args:
            findings: Canonical findings.

        Returns:
            Aggregated data.
        """
        total = len(findings)

        # Severity counts
        severity_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            severity_counts[f.severity.value] += 1

        # Scanner counts
        scanner_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            scanner_counts[f.scanner_id] += 1

        # Category counts
        category_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            category_counts[f.category or "unknown"] += 1

        # CVE count
        cve_count = sum(1 for f in findings if f.cve_ids)

        # CWE count
        cwe_count = sum(1 for f in findings if f.cwe_ids)

        return {
            "total": total,
            "severity_counts": dict(severity_counts),
            "scanner_counts": dict(scanner_counts),
            "category_counts": dict(category_counts),
            "cve_count": cve_count,
            "cwe_count": cwe_count,
        }

    def _aggregate_correlated(
        self,
        findings: list[CorrelatedFinding],
    ) -> dict[str, Any]:
        """Aggregate correlated findings.

        Args:
            findings: Correlated findings.

        Returns:
            Aggregated data.
        """
        total = len(findings)

        # Severity counts
        severity_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            severity_counts[f.severity.value] += 1

        # Scanner counts
        scanner_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            for scanner in f.scanner_sources:
                scanner_counts[scanner] += 1

        # Asset counts
        asset_set: set[str] = set()
        for f in findings:
            if f.affected_asset and f.affected_asset.value:
                asset_set.add(f.affected_asset.value)

        # Service counts
        service_counts: dict[str, int] = defaultdict(int)
        for f in findings:
            if f.affected_service:
                service_counts[f.affected_service] += 1

        # CVE count
        cve_count = sum(1 for f in findings if f.cve_ids)

        # CWE count
        cwe_count = sum(1 for f in findings if f.cwe_ids)

        # Confidence stats
        confidence_scores = [f.confidence.score for f in findings if f.confidence]
        avg_confidence = sum(confidence_scores) / len(confidence_scores) if confidence_scores else 0.0

        return {
            "total": total,
            "severity_counts": dict(severity_counts),
            "scanner_counts": dict(scanner_counts),
            "asset_count": len(asset_set),
            "service_counts": dict(service_counts),
            "cve_count": cve_count,
            "cwe_count": cwe_count,
            "average_confidence": avg_confidence,
        }

    def _empty_aggregation(self) -> dict[str, Any]:
        """Empty aggregation.

        Returns:
            Empty aggregation data.
        """
        return {
            "total": 0,
            "severity_counts": {},
            "scanner_counts": {},
            "category_counts": {},
            "cve_count": 0,
            "cwe_count": 0,
        }

    def aggregate_by_severity(
        self,
        findings: list[CanonicalFinding] | list[CorrelatedFinding],
    ) -> dict[str, list[Any]]:
        """Aggregate findings by severity.

        Args:
            findings: Findings.

        Returns:
            Findings grouped by severity.
        """
        result: dict[str, list[Any]] = defaultdict(list)

        for finding in findings:
            result[finding.severity.value].append(finding)

        return dict(result)

    def aggregate_by_scanner(
        self,
        findings: list[CanonicalFinding],
    ) -> dict[str, list[CanonicalFinding]]:
        """Aggregate findings by scanner.

        Args:
            findings: Findings.

        Returns:
            Findings grouped by scanner.
        """
        result: dict[str, list[CanonicalFinding]] = defaultdict(list)

        for finding in findings:
            result[finding.scanner_id].append(finding)

        return dict(result)
