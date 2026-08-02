"""Tag Enricher for Sentinel SIEM.

Tag enrichment for normalized findings.
"""

from __future__ import annotations

import structlog

from app.normalization.canonical.finding import CanonicalFinding
from app.normalization.canonical.severity import Severity

logger = structlog.get_logger()


class TagEnricher:
    """Tag enricher.

    Enriches findings with relevant tags.

    Example:
        enricher = TagEnricher()
        enriched = await enricher.enrich(finding)
    """

    # Severity tags
    SEVERITY_TAGS: dict[Severity, str] = {
        Severity.CRITICAL: "severity:critical",
        Severity.HIGH: "severity:high",
        Severity.MEDIUM: "severity:medium",
        Severity.LOW: "severity:low",
        Severity.INFORMATIONAL: "severity:info",
        Severity.UNKNOWN: "severity:unknown",
    }

    async def enrich(self, finding: CanonicalFinding) -> CanonicalFinding:
        """Enrich finding with tags.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        if finding.tags is None:
            finding.tags = []

        # Add severity tag
        if finding.severity:
            severity_tag = self.SEVERITY_TAGS.get(finding.severity)
            if severity_tag and severity_tag not in finding.tags:
                finding.tags.append(severity_tag)

        # Add scanner tag
        if finding.scanner_id:
            scanner_tag = f"scanner:{finding.scanner_id.lower()}"
            if scanner_tag not in finding.tags:
                finding.tags.append(scanner_tag)

        # Add category tag
        if finding.category:
            category_tag = f"category:{finding.category.lower()}"
            if category_tag not in finding.tags:
                finding.tags.append(category_tag)

        # Add evidence type tags
        if finding.evidence:
            for evidence in finding.evidence:
                evidence_tag = f"evidence:{evidence.evidence_type.lower()}"
                if evidence_tag not in finding.tags:
                    finding.tags.append(evidence_tag)

        # Add asset tags
        if finding.asset:
            if finding.asset.asset_type:
                asset_type_tag = f"asset:{finding.asset.asset_type.value.lower()}"
                if asset_type_tag not in finding.tags:
                    finding.tags.append(asset_type_tag)

            if finding.asset.platform:
                platform_tag = f"platform:{finding.asset.platform.lower()}"
                if platform_tag not in finding.tags:
                    finding.tags.append(platform_tag)

        # Add network tags
        if finding.affected_port:
            finding.tags.append("network")

        if finding.protocol:
            protocol_tag = f"protocol:{finding.protocol.lower()}"
            if protocol_tag not in finding.tags:
                finding.tags.append(protocol_tag)

        return finding
