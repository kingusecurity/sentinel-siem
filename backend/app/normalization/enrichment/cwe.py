"""CWE Enricher for Sentinel SIEM.

CWE-based enrichment for normalized findings.
"""

from __future__ import annotations

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.mapping.cwe_mapper import CWEMapper

logger = structlog.get_logger()


class CWEEnricher:
    """CWE enricher.

    Enriches findings based on CWE data.

    Example:
        enricher = CWEEnricher()
        enriched = await enricher.enrich(finding)
    """

    def __init__(self) -> None:
        """Initialize enricher."""
        self._mapper = CWEMapper()

    async def enrich(self, finding: CanonicalFinding) -> CanonicalFinding:
        """Enrich finding with CWE data.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        if not finding.cwe_ids:
            return finding

        # Validate and normalize CWE IDs
        normalized_cwes = []
        for cwe_id in finding.cwe_ids:
            normalized = self._mapper.normalize(cwe_id)
            if normalized:
                normalized_cwes.append(normalized)
            else:
                logger.warning("invalid_cwe_id", cwe_id=cwe_id)

        finding.cwe_ids = normalized_cwes

        # Add CWE-related tags
        if normalized_cwes:
            if "cwe" not in finding.tags:
                finding.tags.append("cwe")

            # Check for injection CWEs
            injection_cwes = [c for c in normalized_cwes if self._mapper.is_injection(c)]
            if injection_cwes:
                finding.tags.append("injection")

            # Check for authentication CWEs
            auth_cwes = [c for c in normalized_cwes if self._mapper.is_authentication(c)]
            if auth_cwes:
                finding.tags.append("authentication")

        return finding
