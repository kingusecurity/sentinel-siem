"""Executive Report Model for Sentinel SIEM Reporting Engine.

Executive report data structures.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.normalization.canonical.severity import Severity
from app.reporting.models.chart import ChartData


@dataclass(frozen=True)
class ExecutiveSummary:
    """Immutable executive summary.

    Contains executive summary data.

    Attributes:
        title: Summary title.
        overview: Overview text.
        security_score: Overall security score.
        risk_level: Risk level.
        key_findings: Key findings count.
        critical_findings: Critical findings count.
        high_findings: High findings count.
        recommendations_count: Recommendations count.
    """

    title: str = "Executive Summary"
    overview: str = ""
    security_score: float = 0.0
    risk_level: str = "unknown"
    key_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    recommendations_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "title": self.title,
            "overview": self.overview,
            "security_score": self.security_score,
            "risk_level": self.risk_level,
            "key_findings": self.key_findings,
            "critical_findings": self.critical_findings,
            "high_findings": self.high_findings,
            "recommendations_count": self.recommendations_count,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExecutiveSummary:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ExecutiveSummary instance.
        """
        return cls(
            title=data.get("title", "Executive Summary"),
            overview=data.get("overview", ""),
            security_score=data.get("security_score", 0.0),
            risk_level=data.get("risk_level", "unknown"),
            key_findings=data.get("key_findings", 0),
            critical_findings=data.get("critical_findings", 0),
            high_findings=data.get("high_findings", 0),
            recommendations_count=data.get("recommendations_count", 0),
        )


@dataclass(frozen=True)
class BusinessRisk:
    """Immutable business risk.

    Contains business risk assessment.

    Attributes:
        title: Risk title.
        description: Risk description.
        impact: Business impact.
        likelihood: Likelihood.
        risk_score: Risk score.
        mitigation: Mitigation steps.
    """

    title: str = ""
    description: str = ""
    impact: str = ""
    likelihood: str = ""
    risk_score: float = 0.0
    mitigation: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "title": self.title,
            "description": self.description,
            "impact": self.impact,
            "likelihood": self.likelihood,
            "risk_score": self.risk_score,
            "mitigation": self.mitigation,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BusinessRisk:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            BusinessRisk instance.
        """
        return cls(
            title=data.get("title", ""),
            description=data.get("description", ""),
            impact=data.get("impact", ""),
            likelihood=data.get("likelihood", ""),
            risk_score=data.get("risk_score", 0.0),
            mitigation=data.get("mitigation", []),
        )


@dataclass(frozen=True)
class RiskTrend:
    """Immutable risk trend.

    Contains risk trend data.

    Attributes:
        periods: Time periods.
        scores: Risk scores.
        direction: Trend direction.
        change_rate: Rate of change.
    """

    periods: list[str] = field(default_factory=list)
    scores: list[float] = field(default_factory=list)
    direction: str = "stable"
    change_rate: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "periods": self.periods,
            "scores": self.scores,
            "direction": self.direction,
            "change_rate": self.change_rate,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RiskTrend:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            RiskTrend instance.
        """
        return cls(
            periods=data.get("periods", []),
            scores=data.get("scores", []),
            direction=data.get("direction", "stable"),
            change_rate=data.get("change_rate", 0.0),
        )


@dataclass(frozen=True)
class ExecutiveReport:
    """Immutable executive report.

    Contains complete executive report data.

    Attributes:
        report_id: Report identifier.
        title: Report title.
        summary: Executive summary.
        business_risks: Business risks.
        risk_trend: Risk trend.
        charts: Charts.
        recommendations: Recommendations.
        next_steps: Next steps.
        metadata: Report metadata.
    """

    report_id: str = ""
    title: str = ""
    summary: ExecutiveSummary = field(default_factory=ExecutiveSummary)
    business_risks: list[BusinessRisk] = field(default_factory=list)
    risk_trend: RiskTrend = field(default_factory=RiskTrend)
    charts: list[ChartData] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary.

        Returns:
            Dictionary representation.
        """
        return {
            "report_id": self.report_id,
            "title": self.title,
            "summary": self.summary.to_dict(),
            "business_risks": [r.to_dict() for r in self.business_risks],
            "risk_trend": self.risk_trend.to_dict(),
            "charts": [c.to_dict() for c in self.charts],
            "recommendations": self.recommendations,
            "next_steps": self.next_steps,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExecutiveReport:
        """Create from dictionary.

        Args:
            data: Dictionary data.

        Returns:
            ExecutiveReport instance.
        """
        return cls(
            report_id=data.get("report_id", ""),
            title=data.get("title", ""),
            summary=ExecutiveSummary.from_dict(data.get("summary", {})),
            business_risks=[BusinessRisk.from_dict(r) for r in data.get("business_risks", [])],
            risk_trend=RiskTrend.from_dict(data.get("risk_trend", {})),
            charts=[ChartData.from_dict(c) for c in data.get("charts", [])],
            recommendations=data.get("recommendations", []),
            next_steps=data.get("next_steps", []),
            metadata=data.get("metadata", {}),
        )
