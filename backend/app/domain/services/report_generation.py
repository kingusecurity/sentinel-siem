"""Report Generation Domain Service for Sentinel SIEM.

Pure business logic for generating security reports.
No infrastructure dependencies.

Example:
    service = ReportGenerationService()
    content = service.generate_summary(assessment, findings)
"""

from __future__ import annotations

from typing import Any
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.domain.value_objects.severity import Severity
from app.domain.value_objects.risk_score import RiskScore


@dataclass(frozen=True)
class ReportSection:
    """A section in a report.

    Attributes:
        title: Section title.
        content: Section content.
        order: Display order.
    """

    title: str
    content: str
    order: int = 0


@dataclass(frozen=True)
class ReportSummary:
    """Summary data for a report.

    Attributes:
        title: Report title.
        executive_summary: Executive summary text.
        sections: Report sections.
        statistics: Report statistics.
        generated_at: Generation timestamp.
    """

    title: str
    executive_summary: str
    sections: list[ReportSection]
    statistics: dict[str, Any]
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class ReportGenerationService:
    """Domain service for report generation.

    Generates report content based on assessment data,
    findings, and business requirements.

    Business Rules:
    - Executive summary must highlight critical issues
    - Statistics must be accurate
    - Sections must be well-organized
    - Reports must include actionable recommendations
    """

    def generate_summary(
        self,
        assessment: Any,
        findings: list[Any],
        assets: list[Any] | None = None,
    ) -> ReportSummary:
        """Generate a summary report.

        Args:
            assessment: The assessment entity.
            findings: List of findings.
            assets: Optional list of assets.

        Returns:
            Generated report summary.
        """
        # Calculate statistics
        statistics = self._calculate_statistics(findings, assets)

        # Generate executive summary
        executive_summary = self._generate_executive_summary(
            assessment, findings, statistics
        )

        # Generate sections
        sections = [
            self._generate_overview_section(assessment),
            self._generate_findings_section(findings, statistics),
            self._generate_recommendations_section(findings),
        ]

        return ReportSummary(
            title=f"Security Assessment Report - {assessment.name}",
            executive_summary=executive_summary,
            sections=sections,
            statistics=statistics,
        )

    def _calculate_statistics(
        self,
        findings: list[Any],
        assets: list[Any] | None,
    ) -> dict[str, Any]:
        """Calculate report statistics."""
        total_findings = len(findings)

        # Count by severity
        severity_counts: dict[str, int] = {}
        for finding in findings:
            if hasattr(finding, 'severity'):
                label = finding.severity.label
                severity_counts[label] = severity_counts.get(label, 0) + 1

        # Count by status
        status_counts: dict[str, int] = {}
        for finding in findings:
            if hasattr(finding, 'status'):
                status = finding.status.value
                status_counts[status] = status_counts.get(status, 0) + 1

        # Calculate risk distribution
        critical_count = severity_counts.get("Critical", 0)
        high_count = severity_counts.get("High", 0)

        return {
            "total_findings": total_findings,
            "total_assets": len(assets) if assets else 0,
            "severity_distribution": severity_counts,
            "status_distribution": status_counts,
            "critical_count": critical_count,
            "high_count": high_count,
            "needs_immediate_action": critical_count + high_count,
        }

    def _generate_executive_summary(
        self,
        assessment: Any,
        findings: list[Any],
        statistics: dict[str, Any],
    ) -> str:
        """Generate executive summary text."""
        total = statistics["total_findings"]
        critical = statistics["critical_count"]
        high = statistics["high_count"]

        if total == 0:
            return "No security findings were identified during this assessment."

        summary_parts = [
            f"This assessment identified {total} security finding(s).",
        ]

        if critical > 0:
            summary_parts.append(
                f"There are {critical} critical finding(s) requiring immediate attention."
            )

        if high > 0:
            summary_parts.append(
                f"There are {high} high-severity finding(s) that should be addressed promptly."
            )

        if critical == 0 and high == 0:
            summary_parts.append("No critical or high-severity findings were identified.")

        return " ".join(summary_parts)

    def _generate_overview_section(self, assessment: Any) -> ReportSection:
        """Generate overview section."""
        content = f"""
Assessment Name: {assessment.name}
Status: {assessment.status}
Assets Assessed: {assessment.asset_count}
Findings Identified: {assessment.finding_count}
"""
        return ReportSection(
            title="Assessment Overview",
            content=content.strip(),
            order=1,
        )

    def _generate_findings_section(
        self,
        findings: list[Any],
        statistics: dict[str, Any],
    ) -> ReportSection:
        """Generate findings section."""
        severity_dist = statistics.get("severity_distribution", {})

        content_lines = ["Findings by Severity:"]
        for severity, count in severity_dist.items():
            content_lines.append(f"  - {severity}: {count}")

        return ReportSection(
            title="Findings Summary",
            content="\n".join(content_lines),
            order=2,
        )

    def _generate_recommendations_section(self, findings: list[Any]) -> ReportSection:
        """Generate recommendations section."""
        recommendations = []

        # Add general recommendations based on findings
        critical_findings = [
            f for f in findings
            if hasattr(f, 'severity') and f.severity.is_critical
        ]

        if critical_findings:
            recommendations.append(
                "CRITICAL: Immediately address all critical findings to reduce risk."
            )

        high_findings = [
            f for f in findings
            if hasattr(f, 'severity') and f.severity.is_high
        ]

        if high_findings:
            recommendations.append(
                "HIGH: Address high-severity findings within the next sprint."
            )

        if not recommendations:
            recommendations.append("Continue monitoring and maintain current security posture.")

        return ReportSection(
            title="Recommendations",
            content="\n".join(f"• {r}" for r in recommendations),
            order=3,
        )
