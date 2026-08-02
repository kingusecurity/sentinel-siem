"""Recommendations Template for Sentinel SIEM Reporting Engine.

Recommendations section template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.executive_report import ExecutiveReport


class RecommendationsTemplate:
    """Recommendations template.

    Generates recommendations section content.

    Example:
        template = RecommendationsTemplate()
        content = template.render(report)
    """

    def render(self, report: ExecutiveReport) -> str:
        """Render recommendations section.

        Args:
            report: Executive report.

        Returns:
            Rendered content.
        """
        parts = []

        parts.append("## Recommendations")
        parts.append("")

        # Immediate actions
        if report.summary.critical_findings > 0:
            parts.append("### Immediate Actions Required")
            parts.append("")
            parts.append(
                f"**{report.summary.critical_findings} critical finding(s)** "
                "require immediate attention."
            )
            parts.append("")

        # Recommendations list
        if report.recommendations:
            parts.append("### Priority Actions")
            parts.append("")
            for i, rec in enumerate(report.recommendations, 1):
                parts.append(f"{i}. {rec}")
            parts.append("")

        # Next steps
        if report.next_steps:
            parts.append("### Next Steps")
            parts.append("")
            for step in report.next_steps:
                parts.append(f"- {step}")
            parts.append("")

        # Long-term recommendations
        parts.append("### Long-term Recommendations")
        parts.append("")
        parts.extend([
            "- Implement continuous security monitoring",
            "- Establish regular vulnerability assessment program",
            "- Enhance security awareness training",
            "- Review and update incident response procedures",
            "- Consider implementing additional security controls",
        ])

        return "\n".join(parts)
