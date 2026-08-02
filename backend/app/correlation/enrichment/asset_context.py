"""Asset Context Enricher for Sentinel SIEM Correlation Engine.

Asset context enrichment.
"""

from __future__ import annotations

import structlog

from app.correlation.models.correlated_finding import CorrelatedFinding

logger = structlog.get_logger()


class AssetContextEnricher:
    """Asset context enricher.

    Enriches findings with asset context.

    Example:
        enricher = AssetContextEnricher()
        enriched = await enricher.enrich(finding)
    """

    async def enrich(self, finding: CorrelatedFinding) -> CorrelatedFinding:
        """Enrich finding with asset context.

        Args:
            finding: Finding to enrich.

        Returns:
            Enriched finding.
        """
        # Add asset-related tags
        if finding.affected_asset:
            asset = finding.affected_asset

            if asset.asset_type:
                asset_type_tag = f"asset:{asset.asset_type.value.lower()}"
                if asset_type_tag not in finding.tags:
                    finding.tags.append(asset_type_tag)

            if asset.platform:
                platform_tag = f"platform:{asset.platform.lower()}"
                if platform_tag not in finding.tags:
                    finding.tags.append(platform_tag)

        # Add network tags
        if finding.affected_port:
            if "network" not in finding.tags:
                finding.tags.append("network")

        if finding.affected_service:
            service_tag = f"service:{finding.affected_service.lower()}"
            if service_tag not in finding.tags:
                finding.tags.append(service_tag)

        if finding.affected_url:
            if "web" not in finding.tags:
                finding.tags.append("web")

        return finding
