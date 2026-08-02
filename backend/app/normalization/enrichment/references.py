"""Reference Enricher for Sentinel SIEM.

Reference enrichment for normalized findings.
"""

from __future__ import annotations

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.reference import Reference, ReferenceType

logger = structlog.get_logger()


class ReferenceEnricher:
    """Reference enricher.

    Enriches findings with additional references.

    Example:
        enricher = ReferenceEnricher()
        enriched = await enricher.enrich(finding)
    """

    async def enrich(self, finding: CanonicalFinding) -> CanonicalFinding:
        """Enrich finding with references.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        if finding.references is None:
            finding.references = []

        # Add CVE references
        if finding.cve_ids:
            for cve_id in finding.cve_ids:
                ref = Reference(
                    reference_type=ReferenceType.CVE,
                    value=cve_id,
                    source="enrichment",
                )
                if ref not in finding.references:
                    finding.references.append(ref)

        # Add CWE references
        if finding.cwe_ids:
            for cwe_id in finding.cwe_ids:
                ref = Reference(
                    reference_type=ReferenceType.CWE,
                    value=cwe_id,
                    source="enrichment",
                )
                if ref not in finding.references:
                    finding.references.append(ref)

        # Add scanner reference
        if finding.scanner_finding_id:
            ref = Reference(
                reference_type=ReferenceType.OTHER,
                value=f"Scanner Finding: {finding.scanner_finding_id}",
                source=finding.scanner_id,
            )
            if ref not in finding.references:
                finding.references.append(ref)

        return finding
