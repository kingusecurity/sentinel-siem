"""Technical Service for Sentinel SIEM Reporting Engine.

Technical report generation service.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.technical_report import (
    TechnicalReport,
    FindingDetail,
    AssetSummary,
    TimelineEvent,
)
from app.reporting.models.evidence import EvidenceEntry

logger = structlog.get_logger()


class TechnicalService:
    """Technical service.

    Generates technical reports.

    Example:
        service = TechnicalService()
        report = await service.generate_technical_report(findings)
    """

    def __init__(self) -> None:
        """Initialize service."""
        pass

    async def generate_technical_report(
        self,
        findings: list[CorrelatedFinding],
        options: dict[str, Any] | None = None,
    ) -> TechnicalReport:
        """Generate technical report.

        Args:
            findings: Correlated findings.
            options: Options.

        Returns:
            Technical report.
        """
        options = options or {}

        # Create finding details
        finding_details = self._create_finding_details(findings)

        # Create asset summaries
        asset_summaries = self._create_asset_summaries(findings)

        # Create timeline
        timeline = self._create_timeline(findings)

        return TechnicalReport(
            report_id=options.get("report_id", ""),
            title=options.get("title", "Technical Security Report"),
            findings=finding_details,
            assets=asset_summaries,
            timeline=timeline,
            metadata=options.get("metadata", {}),
        )

    def _create_finding_details(
        self,
        findings: list[CorrelatedFinding],
    ) -> list[FindingDetail]:
        """Create finding details.

        Args:
            findings: Correlated findings.

        Returns:
            Finding details.
        """
        details = []

        for finding in findings:
            # Create evidence entries
            evidence = [
                EvidenceEntry(
                    evidence_id=e.evidence_id,
                    finding_id=finding.correlation_id,
                    evidence_type=e.evidence_type,
                    title=f"{e.evidence_type} Evidence",
                    description=e.description,
                    content=e.raw_data,
                    source=e.source,
                )
                for e in finding.evidence_bundle.evidence
            ]

            # Extract affected assets
            affected_assets = []
            if finding.affected_asset and finding.affected_asset.value:
                affected_assets.append(finding.affected_asset.value)

            # Extract affected services
            affected_services = [finding.affected_service] if finding.affected_service else []

            # Extract affected ports
            affected_ports = [finding.affected_port] if finding.affected_port else []

            detail = FindingDetail(
                finding=finding,
                evidence=evidence,
                recommendations=[r.description for r in finding.recommendations],
                affected_assets=affected_assets,
                affected_services=affected_services,
                affected_ports=affected_ports,
            )
            details.append(detail)

        return details

    def _create_asset_summaries(
        self,
        findings: list[CorrelatedFinding],
    ) -> list[AssetSummary]:
        """Create asset summaries.

        Args:
            findings: Correlated findings.

        Returns:
            Asset summaries.
        """
        asset_map: dict[str, dict[str, Any]] = {}

        for finding in findings:
            asset = finding.affected_asset
            if asset and asset.value:
                asset_id = asset.value

                if asset_id not in asset_map:
                    asset_map[asset_id] = {
                        "asset_id": asset_id,
                        "asset_type": asset.asset_type.value if asset.asset_type else "",
                        "ip_address": asset.value if self._is_ip(asset.value) else "",
                        "hostname": asset.value if not self._is_ip(asset.value) else "",
                        "finding_count": 0,
                        "risk_score": 0.0,
                        "services": set(),
                        "ports": set(),
                    }

                asset_info = asset_map[asset_id]
                asset_info["finding_count"] += 1

                if finding.affected_service:
                    asset_info["services"].add(finding.affected_service)
                if finding.affected_port:
                    asset_info["ports"].add(finding.affected_port)

        # Convert to AssetSummary objects
        summaries = []
        for asset_info in asset_map.values():
            summary = AssetSummary(
                asset_id=asset_info["asset_id"],
                asset_type=asset_info["asset_type"],
                ip_address=asset_info["ip_address"],
                hostname=asset_info["hostname"],
                finding_count=asset_info["finding_count"],
                services=list(asset_info["services"]),
                ports=sorted(asset_info["ports"]),
            )
            summaries.append(summary)

        return sorted(summaries, key=lambda s: s.finding_count, reverse=True)

    def _create_timeline(
        self,
        findings: list[CorrelatedFinding],
    ) -> list[TimelineEvent]:
        """Create timeline events.

        Args:
            findings: Correlated findings.

        Returns:
            Timeline events.
        """
        events = []

        for finding in findings:
            # Add correlation event
            event = TimelineEvent(
                event_id=f"timeline_{finding.correlation_id}",
                timestamp=finding.correlated_at,
                event_type="correlation",
                description=f"Finding correlated: {finding.title}",
                source=", ".join(finding.scanner_sources),
            )
            events.append(event)

            # Add discovery events
            for discovery_time in finding.discovery_timeline:
                discovery_event = TimelineEvent(
                    event_id=f"discovery_{finding.correlation_id}_{discovery_time.timestamp()}",
                    timestamp=discovery_time,
                    event_type="discovery",
                    description=f"Finding discovered: {finding.title}",
                    source=", ".join(finding.scanner_sources),
                )
                events.append(discovery_event)

        return sorted(events, key=lambda e: e.timestamp)

    def _is_ip(self, value: str) -> bool:
        """Check if value is an IP address.

        Args:
            value: Value to check.

        Returns:
            True if IP address.
        """
        parts = value.split(".")
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            return False
