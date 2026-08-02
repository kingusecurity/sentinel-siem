"""Risks Template for Sentinel SIEM Reporting Engine.

Risks section template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.executive_report import ExecutiveReport


class RisksTemplate:
    """Risks template.

    Generates risks section content.

    Example:
        template = RisksTemplate()
        content = template.render(report)
    """

    def render(self, report: ExecutiveReport) -> str:
        """Render risks section.

        Args:
            report: Executive report.

        Returns:
            Rendered content.
        """
        parts = []

        parts.append("## Business Risk Assessment")
        parts.append("")

        # Security score
        parts.append("### Overall Security Score")
        parts.append("")
        score = report.summary.security_score
        parts.append(f"**Score:** {score:.1f}/100")
        parts.append("")

        # Risk level
        risk_level = report.summary.risk_level
        parts.append(f"**Risk Level:** {risk_level.upper()}")
        parts.append("")

        # Risk trend
        if report.risk_trend.direction != "stable":
            direction = "increasing" if report.risk_trend.direction == "up" else "decreasing"
            parts.append(f"**Trend:** Risk is {direction}")
            parts.append("")

        # Business risks
        if report.business_risks:
            parts.append("### Identified Risks")
            parts.append("")

            for risk in report.business_risks:
                parts.extend(self._render_risk(risk))
                parts.append("")

        return "\n".join(parts)

    def _render_risk(self, risk: Any) -> list[str]:
        """Render single risk.

        Args:
            risk: Business risk.

        Returns:
            Rendered lines.
        """
        lines = []

        lines.append(f"#### {risk.title}")
        lines.append("")
        lines.append(f"**Impact:** {risk.impact}")
        lines.append(f"**Likelihood:** {risk.likelihood}")
        lines.append(f"**Risk Score:** {risk.risk_score:.1f}")
        lines.append("")

        if risk.description:
            lines.append(risk.description)
            lines.append("")

        if risk.mitigation:
            lines.append("**Mitigation:**")
            for item in risk.mitigation:
                lines.append(f"- {item}")
            lines.append("")

        return lines
