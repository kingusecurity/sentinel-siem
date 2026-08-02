"""HTML Export for Sentinel SIEM Reporting Engine.

HTML export handler.
"""

from __future__ import annotations

from typing import Any

import structlog

from app.reporting.models.report import Report
from app.reporting.models.export import ExportConfig, ExportResult, ExportFormat

logger = structlog.get_logger()


class HTMLExporter:
    """HTML exporter.

    Exports reports to HTML format.

    Example:
        exporter = HTMLExporter()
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
        """Export report to HTML.

        Args:
            report: Report to export.
            config: Export configuration.

        Returns:
            Export result.
        """
        try:
            # Generate HTML content
            html_content = self._generate_html(report)

            # Write to file
            output_path = config.output_path or f"report_{report.report_id}.html"
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(html_content)

            file_size = len(html_content.encode("utf-8"))

            return ExportResult(
                success=True,
                format=ExportFormat.HTML,
                file_path=output_path,
                file_size=file_size,
                metadata={"content_type": "text/html"},
            )

        except Exception as e:
            logger.error("html_export_error", error=str(e))
            return ExportResult(
                success=False,
                format=ExportFormat.HTML,
                metadata={"error": str(e)},
            )

    def _generate_html(self, report: Report) -> str:
        """Generate HTML content.

        Args:
            report: Report.

        Returns:
            HTML content.
        """
        parts = []

        # HTML header
        parts.append("<!DOCTYPE html>")
        parts.append("<html lang='en'>")
        parts.append("<head>")
        parts.append("<meta charset='UTF-8'>")
        parts.append(f"<title>{report.title}</title>")
        parts.append("<style>")
        parts.append(self._get_css())
        parts.append("</style>")
        parts.append("</head>")
        parts.append("<body>")

        # Add content
        parts.append(f"<h1>{report.title}</h1>")

        # Add executive summary
        if report.executive.summary.overview:
            parts.append("<h2>Executive Summary</h2>")
            parts.append(f"<p>{report.executive.summary.overview}</p>")

        # Add findings
        if report.technical.findings:
            parts.append("<h2>Technical Findings</h2>")
            for finding in report.technical.findings:
                parts.append(f"<h3>{finding.finding.title}</h3>")
                parts.append(f"<p><strong>Severity:</strong> {finding.finding.severity.value}</p>")
                parts.append(f"<p><strong>Confidence:</strong> {finding.finding.confidence.score:.2f}</p>")

        # HTML footer
        parts.append("</body>")
        parts.append("</html>")

        return "\n".join(parts)

    def _get_css(self) -> str:
        """Get CSS styles.

        Returns:
            CSS content.
        """
        return """
        body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        h1 {
            color: #2c3e50;
            border-bottom: 2px solid #3498db;
            padding-bottom: 10px;
        }
        h2 {
            color: #34495e;
            margin-top: 30px;
        }
        h3 {
            color: #7f8c8d;
        }
        .critical { color: #e74c3c; font-weight: bold; }
        .high { color: #e67e22; }
        .medium { color: #f39c12; }
        .low { color: #3498db; }
        """
