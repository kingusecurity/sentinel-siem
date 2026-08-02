"""Enrichment for Sentinel SIEM.

Result enrichment utilities.
"""

from __future__ import annotations

from typing import Any, Callable

import structlog

from app.scanners.core.result import ScannerResult, Finding

logger = structlog.get_logger()


class ResultEnricher:
    """Result enricher.

    Enriches scanner results with additional context.

    Example:
        enricher = ResultEnricher()
        enricher.add_enricher("cve", cve_enricher)
        enriched = await enricher.enrich(result)
    """

    def __init__(self) -> None:
        """Initialize enricher."""
        self._enrichers: dict[str, Callable[..., Any]] = {}

    def add_enricher(
        self,
        name: str,
        enricher: Callable[..., Any],
    ) -> None:
        """Add enricher.

        Args:
            name: Enricher name.
            enricher: Enricher function.
        """
        self._enrichers[name] = enricher

    def remove_enricher(self, name: str) -> None:
        """Remove enricher.

        Args:
            name: Enricher name.
        """
        self._enrichers.pop(name, None)

    async def enrich(self, result: ScannerResult) -> ScannerResult:
        """Enrich result.

        Args:
            result: Scanner result.

        Returns:
            Enriched result.
        """
        enriched_findings = []

        for finding in result.findings:
            enriched_finding = await self._enrich_finding(finding)
            enriched_findings.append(enriched_finding)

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

    async def _enrich_finding(self, finding: Finding) -> Finding:
        """Enrich single finding.

        Args:
            finding: Finding.

        Returns:
            Enriched finding.
        """
        for name, enricher in self._enrichers.items():
            try:
                if asyncio.iscoroutinefunction(enricher):
                    finding = await enricher(finding)
                else:
                    finding = enricher(finding)
            except Exception as e:
                logger.error(
                    "enrichment_error",
                    enricher=name,
                    finding_id=finding.finding_id,
                    error=str(e),
                )

        return finding


class Cvenricher:
    """CVE enricher.

    Enriches findings with CVE data.

    Example:
        enricher = Cvenricher(cvss_db)
        finding = await enricher.enrich(finding)
    """

    def __init__(self, cvss_database: dict[str, dict[str, Any]]) -> None:
        """Initialize enricher.

        Args:
            cvss_database: CVSS score database.
        """
        self._cvss_db = cvss_database

    async def enrich(self, finding: Finding) -> Finding:
        """Enrich finding with CVE data.

        Args:
            finding: Finding.

        Returns:
            Enriched finding.
        """
        if finding.cve_id and finding.cve_id in self._cvss_db:
            cve_data = self._cvss_db[finding.cve_id]
            finding.cvss_score = cve_data.get("cvss_score")
            finding.cvss_vector = cve_data.get("cvss_vector")
            if not finding.description:
                finding.description = cve_data.get("description", "")

        return finding


class CWEEnricher:
    """CWE enricher.

    Enriches findings with CWE descriptions.

    Example:
        enricher = CWEEnricher(cwe_database)
        finding = await enricher.enrich(finding)
    """

    def __init__(self, cwe_database: dict[str, str]) -> None:
        """Initialize enricher.

        Args:
            cwe_database: CWE description database.
        """
        self._cwe_db = cwe_database

    async def enrich(self, finding: Finding) -> Finding:
        """Enrich finding with CWE data.

        Args:
            finding: Finding.

        Returns:
            Enriched finding.
        """
        if finding.cwe_id and finding.cwe_id in self._cwe_db:
            if not finding.description:
                finding.description = self._cwe_db[finding.cwe_id]

        return finding


class GeographicEnricher:
    """Geographic enricher.

    Enriches findings with geographic data.

    Example:
        enricher = GeographicEnricher(geoip_db)
        finding = await enricher.enrich(finding)
    """

    def __init__(self, geoip_database: Any = None) -> None:
        """Initialize enricher.

        Args:
            geoip_database: GeoIP database.
        """
        self._geoip_db = geoip_database

    async def enrich(self, finding: Finding) -> Finding:
        """Enrich finding with geographic data.

        Args:
            finding: Finding.

        Returns:
            Enriched finding.
        """
        # In production, would lookup IP in GeoIP database
        return finding


class ContextEnricher:
    """Context enricher.

    Enriches findings with contextual information.

    Example:
        enricher = ContextEnricher(
            asset_database=assets,
            owner_mapping=owners,
        )
        finding = await enricher.enrich(finding)
    """

    def __init__(
        self,
        asset_database: dict[str, dict[str, Any]] | None = None,
        owner_mapping: dict[str, str] | None = None,
    ) -> None:
        """Initialize enricher.

        Args:
            asset_database: Asset database.
            owner_mapping: Owner mapping.
        """
        self._assets = asset_database or {}
        self._owners = owner_mapping or {}

    async def enrich(self, finding: Finding) -> Finding:
        """Enrich finding with context.

        Args:
            finding: Finding.

        Returns:
            Enriched finding.
        """
        # Add asset information
        if finding.target in self._assets:
            asset = self._assets[finding.target]
            finding.metadata["asset_name"] = asset.get("name")
            finding.metadata["asset_type"] = asset.get("type")
            finding.metadata["asset_criticality"] = asset.get("criticality")

        # Add owner information
        if finding.target in self._owners:
            finding.metadata["owner"] = self._owners[finding.target]

        return finding


# Import asyncio for async checks
import asyncio
