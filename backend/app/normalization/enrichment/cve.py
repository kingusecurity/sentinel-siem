"""CVE Enricher for Sentinel SIEM.

CVE-based enrichment for normalized findings.
"""

from __future__ import annotations

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity
from app.normalization.mapping.cve_mapper import CVEMapper

logger = structlog.get_logger()


class CVEEnricher:
    """CVE enricher.

    Enriches findings based on CVE data.

    Example:
        enricher = CVEEnricher()
        enriched = await enricher.enrich(finding)
    """

    def __init__(self) -> None:
        """Initialize enricher."""
        self._mapper = CVEMapper()

    async def enrich(self, finding: CanonicalFinding) -> CanonicalFinding:
        """Enrich finding with CVE data.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        if not finding.cve_ids:
            return finding

        # Validate and normalize CVE IDs
        normalized_cves = []
        for cve_id in finding.cve_ids:
            normalized = self._mapper.normalize(cve_id)
            if normalized:
                normalized_cves.append(normalized)
            else:
                logger.warning("invalid_cve_id", cve_id=cve_id)

        finding.cve_ids = normalized_cves

        # Add CVE-related tags
        if normalized_cves:
            if "cve" not in finding.tags:
                finding.tags.append("cve")

            # Check for recent CVEs
            recent_cves = [c for c in normalized_cves if self._mapper.is_recent(c, years=2)]
            if recent_cves:
                finding.tags.append("recent_cve")

        return finding
