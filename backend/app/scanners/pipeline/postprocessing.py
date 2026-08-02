"""Postprocessing for Sentinel SIEM.

Scanner postprocessing pipeline.
"""

from __future__ import annotations

from typing import Any, Callable

import structlog

from app.scanners.core.result import ScannerResult, Finding, ResultStatus

logger = structlog.get_logger()


class Postprocessor:
    """Postprocessor interface.

    All postprocessors must implement this interface.

    Example:
        class MyPostprocessor(BasePostprocessor):
            async def process(self, result: ScannerResult) -> ScannerResult:
                # Process result
                return result
    """

    async def process(self, result: ScannerResult) -> ScannerResult:
        """Process result.

        Args:
            result: Scanner result.

        Returns:
            Processed result.
        """
        raise NotImplementedError


class FindingFilterPostprocessor(Postprocessor):
    """Finding filter postprocessor.

    Filters findings based on criteria.

    Example:
        postprocessor = FindingFilterPostprocessor(
            min_severity="medium",
            exclude_categories=["informational"],
        )
        result = await postprocessor.process(result)
    """

    SEVERITY_ORDER = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "informational": 4,
        "unknown": 5,
    }

    def __init__(
        self,
        min_severity: str | None = None,
        max_severity: str | None = None,
        include_categories: list[str] | None = None,
        exclude_categories: list[str] | None = None,
        include_ports: list[int] | None = None,
        exclude_ports: list[int] | None = None,
    ) -> None:
        """Initialize postprocessor.

        Args:
            min_severity: Minimum severity.
            max_severity: Maximum severity.
            include_categories: Include categories.
            exclude_categories: Exclude categories.
            include_ports: Include ports.
            exclude_ports: Exclude ports.
        """
        self._min_severity = min_severity
        self._max_severity = max_severity
        self._include_categories = include_categories
        self._exclude_categories = exclude_categories or []
        self._include_ports = include_ports
        self._exclude_ports = exclude_ports or []

    async def process(self, result: ScannerResult) -> ScannerResult:
        """Process result.

        Args:
            result: Scanner result.

        Returns:
            Processed result.
        """
        filtered_findings = []

        for finding in result.findings:
            if self._should_include(finding):
                filtered_findings.append(finding)

        return ScannerResult(
            result_id=result.result_id,
            execution_id=result.execution_id,
            scanner_id=result.scanner_id,
            status=result.status,
            findings=filtered_findings,
            raw_output=result.raw_output,
            summary=result.summary,
            metadata=result.metadata,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_seconds=result.duration_seconds,
            target_results=result.target_results,
        )

    def _should_include(self, finding: Finding) -> bool:
        """Check if finding should be included.

        Args:
            finding: Finding.

        Returns:
            True if should include.
        """
        # Severity filter
        if self._min_severity:
            if self.SEVERITY_ORDER.get(finding.severity.value, 5) > self.SEVERITY_ORDER.get(self._min_severity, 5):
                return False

        if self._max_severity:
            if self.SEVERITY_ORDER.get(finding.severity.value, 5) < self.SEVERITY_ORDER.get(self._max_severity, 5):
                return False

        # Category filter
        if self._include_categories and finding.category not in self._include_categories:
            return False

        if finding.category in self._exclude_categories:
            return False

        # Port filter
        if self._include_ports and finding.port not in self._include_ports:
            return False

        if finding.port in self._exclude_ports:
            return False

        return True


class FindingDeduplicator(Postprocessor):
    """Finding deduplicator.

    Removes duplicate findings.

    Example:
        postprocessor = FindingDeduplicator()
        result = await postprocessor.process(result)
    """

    async def process(self, result: ScannerResult) -> ScannerResult:
        """Process result.

        Args:
            result: Scanner result.

        Returns:
            Processed result.
        """
        seen = set()
        unique_findings = []

        for finding in result.findings:
            key = self._get_finding_key(finding)
            if key not in seen:
                seen.add(key)
                unique_findings.append(finding)

        return ScannerResult(
            result_id=result.result_id,
            execution_id=result.execution_id,
            scanner_id=result.scanner_id,
            status=result.status,
            findings=unique_findings,
            raw_output=result.raw_output,
            summary=result.summary,
            metadata=result.metadata,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_seconds=result.duration_seconds,
            target_results=result.target_results,
        )

    def _get_finding_key(self, finding: Finding) -> str:
        """Get finding deduplication key.

        Args:
            finding: Finding.

        Returns:
            Deduplication key.
        """
        parts = [
            finding.title,
            finding.target,
            str(finding.port) or "",
            finding.protocol or "",
            finding.severity.value,
        ]
        return "|".join(parts)


class FindingEnricher(Postprocessor):
    """Finding enricher.

    Enriches findings with additional data.

    Example:
        postprocessor = FindingEnricher(
            cvss_lookup=cvss_database,
        )
        result = await postprocessor.process(result)
    """

    def __init__(
        self,
        cvss_lookup: dict[str, float] | None = None,
        cwe_descriptions: dict[str, str] | None = None,
    ) -> None:
        """Initialize postprocessor.

        Args:
            cvss_lookup: CVSS score lookup.
            cwe_descriptions: CWE descriptions.
        """
        self._cvss_lookup = cvss_lookup or {}
        self._cwe_descriptions = cwe_descriptions or {}

    async def process(self, result: ScannerResult) -> ScannerResult:
        """Process result.

        Args:
            result: Scanner result.

        Returns:
            Processed result.
        """
        enriched_findings = []

        for finding in result.findings:
            enriched = self._enrich_finding(finding)
            enriched_findings.append(enriched)

        return ScannerResult(
            result_id=result.result_id,
            execution_id=result.execution_id,
            scanner_id=result.scanner_id,
            status=result.status,
            findings=enriched_findings,
            raw_output=result.raw_output,
            summary=result.summary,
            metadata=result.metadata,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_seconds=result.duration_seconds,
            target_results=result.target_results,
        )

    def _enrich_finding(self, finding: Finding) -> Finding:
        """Enrich single finding.

        Args:
            finding: Finding.

        Returns:
            Enriched finding.
        """
        # Enrich with CVSS score
        if finding.cve_id and finding.cve_id in self._cvss_lookup:
            finding.cvss_score = self._cvss_lookup[finding.cve_id]

        # Enrich with CWE description
        if finding.cwe_id and finding.cwe_id in self._cwe_descriptions:
            if not finding.description:
                finding.description = self._cwe_descriptions[finding.cwe_id]

        return finding


class SummaryGenerator(Postprocessor):
    """Summary generator.

    Generates result summary.

    Example:
        postprocessor = SummaryGenerator()
        result = await postprocessor.process(result)
    """

    async def process(self, result: ScannerResult) -> ScannerResult:
        """Process result.

        Args:
            result: Scanner result.

        Returns:
            Processed result with summary.
        """
        summary = {
            "total_findings": result.finding_count,
            "findings_by_severity": result.findings_by_severity,
            "has_critical": result.has_critical,
            "scanner_id": result.scanner_id,
            "duration_seconds": result.duration_seconds,
        }

        return ScannerResult(
            result_id=result.result_id,
            execution_id=result.execution_id,
            scanner_id=result.scanner_id,
            status=result.status,
            findings=result.findings,
            raw_output=result.raw_output,
            summary=summary,
            metadata=result.metadata,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_seconds=result.duration_seconds,
            target_results=result.target_results,
        )


class PostprocessingPipeline:
    """Postprocessing pipeline.

    Chains multiple postprocessors.

    Example:
        pipeline = PostprocessingPipeline()
        pipeline.add(FindingFilterPostprocessor(min_severity="medium"))
        pipeline.add(FindingDeduplicator())
        result = await pipeline.process(result)
    """

    def __init__(self) -> None:
        """Initialize pipeline."""
        self._postprocessors: list[Postprocessor] = []

    def add(self, postprocessor: Postprocessor) -> None:
        """Add postprocessor.

        Args:
            postprocessor: Postprocessor to add.
        """
        self._postprocessors.append(postprocessor)

    def remove(self, postprocessor: Postprocessor) -> None:
        """Remove postprocessor.

        Args:
            postprocessor: Postprocessor to remove.
        """
        self._postprocessors.remove(postprocessor)

    async def process(self, result: ScannerResult) -> ScannerResult:
        """Process result through all postprocessors.

        Args:
            result: Scanner result.

        Returns:
            Processed result.
        """
        processed = result

        for postprocessor in self._postprocessors:
            processed = await postprocessor.process(processed)

        return processed

    def clear(self) -> None:
        """Clear all postprocessors."""
        self._postprocessors.clear()
