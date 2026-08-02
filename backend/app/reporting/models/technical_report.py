"""Technical Report Model for Sentinel SIEM Reporting Engine.

Technical report data structures.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.normalization.canonical.severity import Severity
from app.normalization.canonical.finding import CanonicalFinding
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.evidence import EvidenceEntry
from app.reporting.models.chart import ChartData


@dataclass(frozen=True)
class FindingDetail:
    """Immutable finding detail.

    Contains detailed finding information.

    Attributes:
        finding: Correlated finding.
        evidence: Evidence entries.
        recommendations: Recommendations.
        affected_assets: Affected assets.
        affected_services: Affected services.
        affected_ports: Affected ports.
    """

    finding: CorrelatedFinding = field(default_factory=CorrelatedFinding)
    evidence: list[EvidenceEntry] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    affected_assets: list[str] = field(default_factory=list)
    affected_services: list[str] = field(default_factory=list)
    affected_ports: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "finding": self.finding.to_dict(),
            "evidence": [e.to_dict() for e in self.evidence],
            "recommendations": self.recommendations,
            "affected_assets": self.affected_assets,
            "affected_services": self.affected_services,
            "affected_ports": self.affected_ports,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingDetail:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            FindingDetail instance.
        """
        return cls(
            finding=CorrelatedFinding.from_dict(data.get("finding", {})),
            evidence=[EvidenceEntry.from_dict(e) for e in data.get("evidence", [])],
            recommendations=data.get("recommendations", []),
            affected_assets=data.get("affected_assets", []),
            affected_services=data.get("affected_services", []),
            affected_ports=data.get("affected_ports", []),
        )


@dataclass(frozen=True)
class AssetSummary:
    """Immutable asset summary.

    Contains asset summary information.

    Attributes:
        asset_id: Asset identifier.
        asset_type: Asset type.
        ip_address: IP address.
        hostname: Hostname.
        finding_count: Finding count.
        risk_score: Risk score.
        services: Services.
        ports: Open ports.
    """

    asset_id: str = ""
    asset_type: str = ""
    ip_address: str = ""
    hostname: str = ""
    finding_count: int = 0
    risk_score: float = 0.0
    services: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "asset_id": self.asset_id,
            "asset_type": self.asset_type,
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "finding_count": self.finding_count,
            "risk_score": self.risk_score,
            "services": self.services,
            "ports": self.ports,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AssetSummary:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            AssetSummary instance.
        """
        return cls(
            asset_id=data.get("asset_id", ""),
            asset_type=data.get("asset_type", ""),
            ip_address=data.get("ip_address", ""),
            hostname=data.get("hostname", ""),
            finding_count=data.get("finding_count", 0),
            risk_score=data.get("risk_score", 0.0),
            services=data.get("services", []),
            ports=data.get("ports", []),
        )


@dataclass(frozen=True)
class TechnicalReport:
    """Immutable technical report.

    Contains complete technical report data.

    Attributes:
        report_id: Report identifier.
        title: Report title.
        findings: Finding details.
        assets: Asset summaries.
        charts: Charts.
        timeline: Timeline events.
        metadata: Report metadata.
    """

    report_id: str = ""
    title: str = ""
    findings: list[FindingDetail] = field(default_factory=list)
    assets: list[AssetSummary] = field(default_factory=list)
    charts: list[ChartData] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "report_id": self.report_id,
            "title": self.title,
            "findings": [f.to_dict() for f in self.findings],
            "assets": [a.to_dict() for a in self.assets],
            "charts": [c.to_dict() for c in self.charts],
            "timeline": [t.to_dict() for t in self.timeline],
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TechnicalReport:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            TechnicalReport instance.
        """
        return cls(
            report_id=data.get("report_id", ""),
            title=data.get("title", ""),
            findings=[FindingDetail.from_dict(f) for f in data.get("findings", [])],
            assets=[AssetSummary.from_dict(a) for a in data.get("assets", [])],
            charts=[ChartData.from_dict(c) for c in data.get("charts", [])],
            timeline=[TimelineEvent.from_dict(t) for t in data.get("timeline", [])],
            metadata=data.get("metadata", {}),
        )


@dataclass(frozen=True)
class TimelineEvent:
    """Immutable timeline event.

    Contains timeline event data.

    Attributes:
        event_id: Event identifier.
        timestamp: Event timestamp.
        event_type: Event type.
        description: Event description.
        source: Event source.
    """

    event_id: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    event_type: str = ""
    description: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "description": self.description,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TimelineEvent:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            TimelineEvent instance.
        """
        return cls(
            event_id=data.get("event_id", ""),
            timestamp=datetime.fromisoformat(data.get("timestamp", datetime.now(timezone.utc).isoformat())),
            event_type=data.get("event_type", ""),
            description=data.get("description", ""),
            source=data.get("source", ""),
        )
