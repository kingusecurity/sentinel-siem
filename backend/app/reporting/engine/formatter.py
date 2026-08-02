"""Formatter for Sentinel SIEM Reporting Engine.

Report formatting.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report

logger = structlog.get_logger()


class ReportFormatter:
    """Report formatter.

    Formats report content.

    Example:
        formatter = ReportFormatter()
        formatted = formatter.format(report)
    """

    def __init__(self) -> None:
        """Initialize formatter."""
        pass

    def format(self, report: Report) -> Report:
        """Format report.

        Args:
            report: Report to format.

        Returns:
            Formatted report.
        """
        # Format sections
        formatted_sections = []
        for section in report.sections:
            formatted = self._format_section(section)
            formatted_sections.append(formatted)

        return Report(
            metadata=report.metadata,
            template=report.template,
            sections=formatted_sections,
            executive=report.executive,
            technical=report.technical,
            appendix=report.appendix,
            charts=report.charts,
            branding=report.branding,
            export_config=report.export_config,
        )

    def _format_section(self, section: Any) -> Any:
        """Format section.

        Args:
            section: Section to format.

        Returns:
            Formatted section.
        """
        # Basic formatting - can be extended
        return section

    def format_table(
        self,
        data: list[dict[str, Any]],
        columns: list[str] | None = None,
    ) -> str:
        """Format data as table.

        Args:
            data: Table data.
            columns: Column names.

        Returns:
            Formatted table.
        """
        if not data:
            return ""

        if columns is None:
            columns = list(data[0].keys())

        # Create header
        header = " | ".join(columns)
        separator = "-+-".join("-" * len(col) for col in columns)

        # Create rows
        rows = []
        for row in data:
            row_str = " | ".join(str(row.get(col, "")) for col in columns)
            rows.append(row_str)

        return "\n".join([header, separator] + rows)

    def format_list(
        self,
        items: list[str],
        ordered: bool = False,
    ) -> str:
        """Format list.

        Args:
            items: List items.
            ordered: Whether list is ordered.

        Returns:
            Formatted list.
        """
        if not items:
            return ""

        lines = []
        for i, item in enumerate(items, 1):
            if ordered:
                lines.append(f"{i}. {item}")
            else:
                lines.append(f"- {item}")

        return "\n".join(lines)

    def format_percentage(self, value: float) -> str:
        """Format percentage.

        Args:
            value: Value to format.

        Returns:
            Formatted percentage.
        """
        return f"{value:.1f}%"
