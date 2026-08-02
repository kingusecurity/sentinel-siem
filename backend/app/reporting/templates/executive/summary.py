"""Summary Template for Sentinel SIEM Reporting Engine.

Executive summary section template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.executive_report import ExecutiveReport


class SummaryTemplate:
    """Summary template.

    Generates executive summary section content.

    Example:
        template = SummaryTemplate()
        content = template.render(report)
    """

    def render(self, report: ExecutiveReport) -> str:
        """Render summary section.

        Args:
            report: Executive report.

        Returns:
            Rendered content.
        """
        parts = []

        parts.append("## Executive Summary")
        parts.append("")

        summary = report.summary

        # Overview
        if summary.overview:
            parts.append(summary.overview)
            parts.append("")

        # Key metrics
        parts.append("### Key Metrics")
        parts.append("")
        parts.append(f"- **Total Findings:** {summary.key_findings}")
        parts.append(f"- **Critical Findings:** {summary.critical_findings}")
        parts.append(f"- **High Findings:** {summary.high_findings}")
        parts.append(f"- **Security Score:** {summary.security_score:.1f}/100")
        parts.append(f"- **Risk Level:** {summary.risk_level.upper()}")
        parts.append("")

        return "\n".join(parts)
