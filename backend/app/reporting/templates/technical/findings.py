"""Findings Template for Sentinel SIEM Reporting Engine.

Findings section template.
"""

from __future__ import annotations

from typing import Any

from app.normalization.canonical.severity import Severity
from app.reporting.models.technical_report import FindingDetail


class FindingsTemplate:
    """Findings template.

    Generates findings section content.

    Example:
        template = FindingsTemplate()
        content = template.render(findings)
    """

    def render(self, findings: list[FindingDetail]) -> str:
        """Render findings section.

        Args:
            findings: Finding details.

        Returns:
            Rendered content.
        """
        if not findings:
            return "No findings identified."

        parts = []

        # Group by severity
        by_severity: dict[str, list[FindingDetail]] = {}
        for finding in findings:
            severity = finding.finding.severity.value
            if severity not in by_severity:
                by_severity[severity] = []
            by_severity[severity].append(finding)

        # Render by severity
        severity_order = ["critical", "high", "medium", "low", "informational"]
        for severity in severity_order:
            if severity in by_severity:
                parts.append(f"## {severity.upper()} Findings")
                parts.append("")

                for detail in by_severity[severity]:
                    parts.extend(self._render_finding(detail))
                    parts.append("")

        return "\n".join(parts)

    def _render_finding(self, detail: FindingDetail) -> list[str]:
        """Render single finding.

        Args:
            detail: Finding detail.

        Returns:
            Rendered lines.
        """
        finding = detail.finding
        lines = []

        lines.append(f"### {finding.title}")
        lines.append("")
        lines.append(f"**Severity:** {finding.severity.value}")
        lines.append(f"**Confidence:** {finding.confidence.score:.2f}")
        lines.append("")

        if finding.description:
            lines.append(finding.description)
            lines.append("")

        # Add CVEs
        if finding.cve_ids:
            lines.append("**CVEs:**")
            for cve in finding.cve_ids:
                lines.append(f"- {cve}")
            lines.append("")

        # Add CWEs
        if finding.cwe_ids:
            lines.append("**CWEs:**")
            for cwe in finding.cwe_ids:
                lines.append(f"- {cwe}")
            lines.append("")

        # Add affected assets
        if detail.affected_assets:
            lines.append("**Affected Assets:**")
            for asset in detail.affected_assets:
                lines.append(f"- {asset}")
            lines.append("")

        # Add affected services
        if detail.affected_services:
            lines.append("**Affected Services:**")
            for service in detail.affected_services:
                lines.append(f"- {service}")
            lines.append("")

        # Add recommendations
        if detail.recommendations:
            lines.append("**Recommendations:**")
            for rec in detail.recommendations:
                lines.append(f"- {rec}")
            lines.append("")

        return lines
