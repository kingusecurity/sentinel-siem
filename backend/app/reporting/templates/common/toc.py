"""TOC Template for Sentinel SIEM Reporting Engine.

Table of contents template.
"""

from __future__ import annotations

from typing import Any

from app.reporting.models.report import Report


class TOCTemplate:
    """Table of contents template.

    Generates table of contents.

    Example:
        template = TOCTemplate()
        content = template.render(report)
    """

    def render(self, report: Report) -> str:
        """Render table of contents.

        Args:
            report: Report.

        Returns:
            Rendered content.
        """
        parts = []

        parts.append("## Table of Contents")
        parts.append("")

        # Add sections
        toc_items = self._collect_items(report)
        for item in toc_items:
            parts.append(f"- {item}")

        return "\n".join(parts)

    def _collect_items(self, report: Report) -> list[str]:
        """Collect TOC items.

        Args:
            report: Report.

        Returns:
            List of items.
        """
        items = []

        # Executive summary
        if report.executive.summary.overview:
            items.append("Executive Summary")

        # Business risks
        if report.executive.business_risks:
            items.append("Business Risk Assessment")

        # Recommendations
        if report.executive.recommendations:
            items.append("Recommendations")

        # Technical findings
        if report.technical.findings:
            items.append("Technical Findings")

        # Assets
        if report.technical.assets:
            items.append("Asset Summary")

        # Timeline
        if report.technical.timeline:
            items.append("Discovery Timeline")

        # Appendix
        if report.appendix.appendices:
            items.append("Appendices")

        return items
