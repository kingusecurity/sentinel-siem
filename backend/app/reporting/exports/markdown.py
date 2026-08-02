"""Markdown Export for Sentinel SIEM Reporting Engine.

Markdown export handler.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report
from app.reporting.models.export import ExportConfig, ExportResult, ExportFormat

logger = structlog.get_logger()


class MarkdownExporter:
    """Markdown exporter.

    Exports reports to Markdown format.

    Example:
        exporter = MarkdownExporter()
        result = await exporter.export(report, config)
    """

    def __init__(self) -> None:
        """Initialize exporter."""
        pass

    async def export(
        self,
        report: Report,
        config: ExportConfig,
    ) -> ExportResult:
        """Export report to Markdown.

        Args:
            report: Report to export.
            config: Export configuration.

        Returns:
            Export result.
        """
        try:
            # Generate Markdown content
            md_content = self._generate_markdown(report)

            # Write to file
            output_path = config.output_path or f"report_{report.report_id}.md"
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(md_content)

            file_size = len(md_content.encode("utf-8"))

            return ExportResult(
                success=True,
                format=ExportFormat.MARKDOWN,
                file_path=output_path,
                file_size=file_size,
                metadata={"content_type": "text/markdown"},
            )

        except Exception as e:
            logger.error("markdown_export_error", error=str(e))
            return ExportResult(
                success=False,
                format=ExportFormat.MARKDOWN,
                metadata={"error": str(e)},
            )

    def _generate_markdown(self, report: Report) -> str:
        """Generate Markdown content.

        Args:
            report: Report.

        Returns:
            Markdown content.
        """
        parts = []

        # Title
        parts.append(f"# {report.title}")
        parts.append("")

        # Metadata
        parts.append(f"**Report ID:** {report.report_id}")
        parts.append(f"**Organization:** {report.metadata.organization}")
        parts.append(f"**Generated:** {report.metadata.created_at.strftime('%Y-%m-%d %H:%M:%S')}")
        parts.append("")

        # Executive summary
        if report.executive.summary.overview:
            parts.append("## Executive Summary")
            parts.append("")
            parts.append(report.executive.summary.overview)
            parts.append("")

        # Findings
        if report.technical.findings:
            parts.append("## Technical Findings")
            parts.append("")
            for finding in report.technical.findings:
                parts.append(f"### {finding.finding.title}")
                parts.append("")
                parts.append(f"- **Severity:** {finding.finding.severity.value}")
                parts.append(f"- **Confidence:** {finding.finding.confidence.score:.2f}")
                parts.append("")

        # Assets
        if report.technical.assets:
            parts.append("## Assets")
            parts.append("")
            for asset in report.technical.assets:
                parts.append(f"### {asset.asset_id}")
                parts.append("")
                parts.append(f"- **Type:** {asset.asset_type}")
                parts.append(f"- **Findings:** {asset.finding_count}")
                parts.append("")

        return "\n".join(parts)
