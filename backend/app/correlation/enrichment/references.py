"""Reference Enricher for Sentinel SIEM Correlation Engine.

Reference enrichment for correlated findings.
"""

from __future__ import annotations

import structlog

from app.correlation.models.correlated_finding import CorrelatedFinding
from app.normalization.canonical.reference import Reference, ReferenceType

logger = structlog.get_logger()


class ReferenceEnricher:
    """Reference enricher.

    Enriches correlated findings with additional references.

    Example:
        enricher = ReferenceEnricher()
        enriched = await enricher.enrich(finding)
    """

    async def enrich(self, finding: CorrelatedFinding) -> CorrelatedFinding:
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
                    source="correlation",
                )
                if ref not in finding.references:
                    finding.references.append(ref)

        # Add CWE references
        if finding.cwe_ids:
            for cwe_id in finding.cwe_ids:
                ref = Reference(
                    reference_type=ReferenceType.CWE,
                    value=cwe_id,
                    source="correlation",
                )
                if ref not in finding.references:
                    finding.references.append(ref)

        # Add CAPEC references
        if finding.capec_ids:
            for capec_id in finding.capec_ids:
                ref = Reference(
                    reference_type=ReferenceType.OTHER,
                    value=f"CAPEC-{capec_id}",
                    source="correlation",
                )
                if ref not in finding.references:
                    finding.references.append(ref)

        # Add OWASP references
        if finding.owasp_top_10:
            for owasp in finding.owasp_top_10:
                ref = Reference(
                    reference_type=ReferenceType.OWASP_TOP_10,
                    value=owasp,
                    source="correlation",
                )
                if ref not in finding.references:
                    finding.references.append(ref)

        return finding
