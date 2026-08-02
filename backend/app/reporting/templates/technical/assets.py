"""Assets Template for Sentinel SIEM Reporting Engine.

Assets section template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.technical_report import AssetSummary


class AssetsTemplate:
    """Assets template.

    Generates assets section content.

    Example:
        template = AssetsTemplate()
        content = template.render(assets)
    """

    def render(self, assets: list[AssetSummary]) -> str:
        """Render assets section.

        Args:
            assets: Asset summaries.

        Returns:
            Rendered content.
        """
        if not assets:
            return "No assets identified."

        parts = []

        parts.append("## Asset Summary")
        parts.append("")

        # Summary table
        parts.append("| Asset | Type | IP/Hostname | Findings | Risk Score |")
        parts.append("|-------|------|-------------|----------|------------|")

        for asset in assets:
            identifier = asset.ip_address or asset.hostname or asset.asset_id
            parts.append(
                f"| {asset.asset_id} | {asset.asset_type} | {identifier} | "
                f"{asset.finding_count} | {asset.risk_score:.1f} |"
            )

        parts.append("")

        # Detailed asset info
        parts.append("## Asset Details")
        parts.append("")

        for asset in assets:
            parts.extend(self._render_asset_detail(asset))
            parts.append("")

        return "\n".join(parts)

    def _render_asset_detail(self, asset: AssetSummary) -> list[str]:
        """Render single asset detail.

        Args:
            asset: Asset summary.

        Returns:
            Rendered lines.
        """
        lines = []

        lines.append(f"### {asset.asset_id}")
        lines.append("")

        if asset.asset_type:
            lines.append(f"**Type:** {asset.asset_type}")
        if asset.ip_address:
            lines.append(f"**IP Address:** {asset.ip_address}")
        if asset.hostname:
            lines.append(f"**Hostname:** {asset.hostname}")

        lines.append(f"**Findings:** {asset.finding_count}")
        lines.append(f"**Risk Score:** {asset.risk_score:.1f}")
        lines.append("")

        if asset.services:
            lines.append("**Services:**")
            for service in asset.services:
                lines.append(f"- {service}")
            lines.append("")

        if asset.ports:
            lines.append("**Open Ports:**")
            for port in asset.ports:
                lines.append(f"- {port}")
            lines.append("")

        return lines
