"""Executive Service for Sentinel SIEM Reporting Engine.

Executive report generation service.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.normalization.canonical.severity import Severity
from app.correlation.models.correlated_finding import CorrelatedFinding
from app.reporting.models.executive_report import (
    ExecutiveReport,
    ExecutiveSummary,
    BusinessRisk,
    RiskTrend,
)

logger = structlog.get_logger()


class ExecutiveService:
    """Executive service.

    Generates executive reports.

    Example:
        service = ExecutiveService()
        report = await service.generate_executive_summary(findings)
    """

    def __init__(self) -> None:
        """Initialize service."""
        pass

    async def generate_executive_summary(
        self,
        findings: list[CorrelatedFinding],
        options: dict[str, Any] | None = None,
    ) -> ExecutiveReport:
        """Generate executive summary.

        Args:
            findings: Correlated findings.
            options: Options.

        Returns:
            Executive report.
        """
        options = options or {}

        # Create summary
        summary = self._create_summary(findings)

        # Create business risks
        business_risks = self._create_business_risks(findings)

        # Create risk trend
        risk_trend = self._create_risk_trend(findings)

        # Generate recommendations
        recommendations = self._generate_recommendations(findings)

        # Generate next steps
        next_steps = self._generate_next_steps(findings)

        return ExecutiveReport(
            report_id=options.get("report_id", ""),
            title=options.get("title", "Executive Security Report"),
            summary=summary,
            business_risks=business_risks,
            risk_trend=risk_trend,
            recommendations=recommendations,
            next_steps=next_steps,
            metadata=options.get("metadata", {}),
        )

    def _create_summary(self, findings: list[CorrelatedFinding]) -> ExecutiveSummary:
        """Create executive summary.

        Args:
            findings: Findings.

        Returns:
            Executive summary.
        """
        total_findings = len(findings)

        # Count by severity
        critical = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in findings if f.severity == Severity.HIGH)
        medium = sum(1 for f in findings if f.severity == Severity.MEDIUM)
        low = sum(1 for f in findings if f.severity == Severity.LOW)

        # Calculate security score (inverse of risk)
        if total_findings == 0:
            security_score = 100.0
        else:
            # Weighted score: critical=10, high=5, medium=2, low=1
            risk_score = (critical * 10 + high * 5 + medium * 2 + low * 1)
            max_risk = total_findings * 10
            security_score = max(0, 100 - (risk_score / max_risk * 100))

        # Determine risk level
        if security_score >= 80:
            risk_level = "low"
        elif security_score >= 60:
            risk_level = "medium"
        elif security_score >= 40:
            risk_level = "high"
        else:
            risk_level = "critical"

        # Generate overview
        overview = self._generate_overview(findings, critical, high, medium, low)

        return ExecutiveSummary(
            title="Executive Summary",
            overview=overview,
            security_score=security_score,
            risk_level=risk_level,
            key_findings=total_findings,
            critical_findings=critical,
            high_findings=high,
            recommendations_count=len(findings),
        )

    def _generate_overview(
        self,
        findings: list[CorrelatedFinding],
        critical: int,
        high: int,
        medium: int,
        low: int,
    ) -> str:
        """Generate overview text.

        Args:
            findings: Findings.
            critical: Critical count.
            high: High count.
            medium: Medium count.
            low: Low count.

        Returns:
            Overview text.
        """
        total = len(findings)

        if total == 0:
            return "No security findings identified during the assessment period."

        overview_parts = [
            f"During the assessment period, {total} security findings were identified.",
            "",
            "Severity Breakdown:",
            f"- Critical: {critical} findings",
            f"- High: {high} findings",
            f"- Medium: {medium} findings",
            f"- Low: {low} findings",
        ]

        # Add scanner diversity note
        scanner_counts = {}
        for finding in findings:
            for scanner in finding.scanner_sources:
                scanner_counts[scanner] = scanner_counts.get(scanner, 0) + 1

        if len(scanner_counts) > 1:
            overview_parts.append("")
            overview_parts.append("Findings were corroborated by multiple security scanners,")
            overview_parts.append("increasing confidence in the results.")

        return "\n".join(overview_parts)

    def _create_business_risks(
        self,
        findings: list[CorrelatedFinding],
    ) -> list[BusinessRisk]:
        """Create business risks.

        Args:
            findings: Findings.

        Returns:
            Business risks.
        """
        risks = []

        # Group findings by risk category
        risk_groups: dict[str, list[CorrelatedFinding]] = {}
        for finding in findings:
            category = self._categorize_risk(finding)
            if category not in risk_groups:
                risk_groups[category] = []
            risk_groups[category].append(finding)

        # Create business risks
        for category, category_findings in risk_groups.items():
            risk = BusinessRisk(
                title=f"{category} Risk",
                description=f"{len(category_findings)} findings related to {category.lower()}",
                impact=self._assess_impact(category, category_findings),
                likelihood=self._assess_likelihood(category_findings),
                risk_score=self._calculate_risk_score(category_findings),
                mitigation=[self._get_mitigation(category)],
            )
            risks.append(risk)

        return sorted(risks, key=lambda r: r.risk_score, reverse=True)

    def _categorize_risk(self, finding: CorrelatedFinding) -> str:
        """Categorize finding risk.

        Args:
            finding: Finding.

        Returns:
            Risk category.
        """
        if finding.has_cve:
            return "Vulnerability"
        if finding.has_attack_techniques:
            return "Threat"
        if finding.affected_service:
            return "Service"
        return "General"

    def _assess_impact(
        self,
        category: str,
        findings: list[CorrelatedFinding],
    ) -> str:
        """Assess business impact.

        Args:
            category: Risk category.
            findings: Findings.

        Returns:
            Impact assessment.
        """
        critical = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high = sum(1 for f in findings if f.severity == Severity.HIGH)

        if critical > 0:
            return "Critical - Immediate action required"
        elif high > 0:
            return "High - Action required within 24 hours"
        else:
            return "Medium - Action required within 7 days"

    def _assess_likelihood(
        self,
        findings: list[CorrelatedFinding],
    ) -> str:
        """Assess likelihood.

        Args:
            findings: Findings.

        Returns:
            Likelihood assessment.
        """
        high_confidence = sum(1 for f in findings if f.confidence.is_high)

        if high_confidence > len(findings) * 0.7:
            return "High"
        elif high_confidence > len(findings) * 0.3:
            return "Medium"
        else:
            return "Low"

    def _calculate_risk_score(
        self,
        findings: list[CorrelatedFinding],
    ) -> float:
        """Calculate risk score.

        Args:
            findings: Findings.

        Returns:
            Risk score (0-100).
        """
        if not findings:
            return 0.0

        severity_scores = {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 1,
            Severity.INFORMATIONAL: 0,
            Severity.UNKNOWN: 0,
        }

        total_score = sum(
            severity_scores.get(f.severity, 0) for f in findings
        )
        max_score = len(findings) * 10

        return (total_score / max_score * 100) if max_score > 0 else 0.0

    def _get_mitigation(self, category: str) -> str:
        """Get mitigation recommendation.

        Args:
            category: Risk category.

        Returns:
            Mitigation text.
        """
        mitigations = {
            "Vulnerability": "Apply security patches and updates immediately",
            "Threat": "Implement threat detection and response procedures",
            "Service": "Review service configurations and access controls",
            "General": "Review and update security policies",
        }
        return mitigations.get(category, "Review security posture")

    def _create_risk_trend(
        self,
        findings: list[CorrelatedFinding],
    ) -> RiskTrend:
        """Create risk trend.

        Args:
            findings: Findings.

        Returns:
            Risk trend.
        """
        # For now, return static trend
        return RiskTrend(
            periods=["Current"],
            scores=[50.0],
            direction="stable",
            change_rate=0.0,
        )

    def _generate_recommendations(
        self,
        findings: list[CorrelatedFinding],
    ) -> list[str]:
        """Generate recommendations.

        Args:
            findings: Findings.

        Returns:
            Recommendations.
        """
        recommendations = []

        # Add critical finding recommendations
        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        if critical:
            recommendations.append(
                f"URGENT: Address {len(critical)} critical findings immediately"
            )

        # Add high finding recommendations
        high = [f for f in findings if f.severity == Severity.HIGH]
        if high:
            recommendations.append(
                f"Priority: Remediate {len(high)} high-severity findings within 24 hours"
            )

        # Add general recommendations
        recommendations.extend([
            "Implement regular vulnerability scanning",
            "Review and update security policies",
            "Conduct security awareness training",
        ])

        return recommendations

    def _generate_next_steps(
        self,
        findings: list[CorrelatedFinding],
    ) -> list[str]:
        """Generate next steps.

        Args:
            findings: Findings.

        Returns:
            Next steps.
        """
        return [
            "Schedule remediation meeting",
            "Assign findings to responsible teams",
            "Set remediation deadlines",
            "Plan follow-up assessment",
        ]
